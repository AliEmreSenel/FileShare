//! Zero-config LAN discovery via mDNS/DNS-SD (`_fileshare._udp.local.`)
//! with a rate-limited UDP multicast/broadcast beacon fallback (default port 53317).

use crate::{
    common::{
        decode_and_verify_record, encode_signed_record, validate_nameplate, verify_now,
        RelayAnnouncement, SignedRelayAnnouncement,
    },
    config::LanConfig,
};
use async_trait::async_trait;
use data_encoding::BASE64URL_NOPAD;
use fileshare_core::{
    discovery::{Discovery, PeerRecord, SignedPeerRecord},
    store::now_secs,
    Error, Identity, PeerId, Result,
};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket as StdUdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{watch, Notify},
};

/// DNS-SD service type advertised on the local network.
pub const MDNS_SERVICE_TYPE: &str = "_fileshare._udp.local.";
/// Wire magic prefix for UDP beacon packets.
const BEACON_MAGIC: &[u8; 4] = b"FSL2";
/// Maximum UDP beacon datagram size accepted from the network.
pub const MAX_BEACON_BYTES: usize = 10 * 1024;
/// Maximum length of a single TXT value chunk (key `r99=` is 4 bytes -> <= 255 total).
const TXT_CHUNK_LEN: usize = 235;
/// Maximum number of TXT chunks allowed for a single peer record.
const MAX_TXT_CHUNKS: usize = 36;
/// Maximum global query replies emitted per second.
const MAX_REPLIES_PER_SEC: u32 = 20;

/// UDP multicast/broadcast beacon messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LanBeaconMsg {
    Announce {
        record: SignedPeerRecord,
    },
    QueryPeer {
        peer: PeerId,
    },
    AnnounceNameplate {
        nameplate: String,
        record: SignedPeerRecord,
    },
    QueryNameplate {
        nameplate: String,
    },
    AnnounceRelay {
        announcement: SignedRelayAnnouncement,
    },
    QueryRelays,
}

/// Verified outcome of decoding a UDP beacon packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedBeacon {
    Announce {
        signed: SignedPeerRecord,
        record: PeerRecord,
    },
    QueryPeer {
        peer: PeerId,
    },
    AnnounceNameplate {
        nameplate: String,
        signed: SignedPeerRecord,
        record: PeerRecord,
    },
    QueryNameplate {
        nameplate: String,
    },
    AnnounceRelay {
        signed: SignedRelayAnnouncement,
        announcement: RelayAnnouncement,
    },
    QueryRelays,
}

/// Encode a [`SignedPeerRecord`] (and optional nameplate) into RFC 6763 TXT key/value pairs.
///
/// Each pair obeys the 255-byte TXT string limit (`len(key) + 1 + len(value) <= 255`).
pub fn encode_txt_pairs(
    record: &SignedPeerRecord,
    nameplate: Option<&str>,
) -> Result<Vec<(String, String)>> {
    if let Some(np) = nameplate {
        validate_nameplate(np)?;
    }
    let raw = encode_signed_record(record)?;
    let b64 = BASE64URL_NOPAD.encode(&raw);
    let chunks: Vec<&str> = b64
        .as_bytes()
        .chunks(TXT_CHUNK_LEN)
        .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
        .collect();
    if chunks.is_empty() || chunks.len() > MAX_TXT_CHUNKS {
        return Err(Error::malformed("record too large for mDNS TXT"));
    }

    let mut props = Vec::with_capacity(chunks.len() + 3);
    props.push(("v".to_string(), "2".to_string()));
    props.push(("n".to_string(), chunks.len().to_string()));
    if let Some(np) = nameplate {
        props.push(("np".to_string(), np.to_string()));
    }
    for (idx, chunk) in chunks.into_iter().enumerate() {
        props.push((format!("r{idx}"), chunk.to_string()));
    }
    Ok(props)
}

/// Decode and verify a [`SignedPeerRecord`] (and optional nameplate) from TXT pairs.
pub fn decode_txt_pairs<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    now: u64,
) -> Result<(SignedPeerRecord, PeerRecord, Option<String>)> {
    let mut map: HashMap<&'a str, &'a str> = HashMap::new();
    for (k, v) in pairs {
        if map.len() > MAX_TXT_CHUNKS + 8 {
            return Err(Error::malformed("too many TXT properties"));
        }
        map.insert(k, v);
    }

    if map.get("v").copied() != Some("2") {
        return Err(Error::malformed("unsupported TXT version"));
    }

    let n_str = map
        .get("n")
        .copied()
        .ok_or_else(|| Error::malformed("missing TXT chunk count"))?;
    let n: usize = n_str
        .parse()
        .map_err(|_| Error::malformed("invalid TXT chunk count"))?;
    if n == 0 || n > MAX_TXT_CHUNKS {
        return Err(Error::malformed("TXT chunk count out of bounds"));
    }

    let nameplate = match map.get("np").copied() {
        Some(np) => {
            validate_nameplate(np)?;
            Some(np.to_string())
        }
        None => None,
    };

    let mut b64 = String::with_capacity(n * TXT_CHUNK_LEN);
    for idx in 0..n {
        let key = format!("r{idx}");
        let chunk = map
            .get(key.as_str())
            .copied()
            .ok_or_else(|| Error::malformed(format!("missing TXT chunk {key}")))?;
        if chunk.len() > TXT_CHUNK_LEN {
            return Err(Error::malformed("TXT chunk exceeds max length"));
        }
        b64.push_str(chunk);
    }

    let raw = BASE64URL_NOPAD
        .decode(b64.as_bytes())
        .map_err(|_| Error::malformed("invalid base64 in TXT record"))?;
    let (signed, verified) = decode_and_verify_record(&raw, now, None)?;
    Ok((signed, verified, nameplate))
}

/// Serialize a [`LanBeaconMsg`] into bounded UDP datagram bytes.
pub fn encode_beacon(msg: &LanBeaconMsg) -> Result<Vec<u8>> {
    if let LanBeaconMsg::AnnounceNameplate { nameplate, .. }
    | LanBeaconMsg::QueryNameplate { nameplate } = msg
    {
        validate_nameplate(nameplate)?;
    }
    let payload = postcard::to_stdvec(msg)?;
    let mut buf = Vec::with_capacity(BEACON_MAGIC.len() + payload.len());
    buf.extend_from_slice(BEACON_MAGIC);
    buf.extend_from_slice(&payload);
    if buf.len() > MAX_BEACON_BYTES {
        return Err(Error::malformed("LAN beacon exceeds MAX_BEACON_BYTES"));
    }
    Ok(buf)
}

/// Parse and cryptographically verify a UDP beacon packet.
pub fn decode_beacon(data: &[u8], now: u64) -> Result<DecodedBeacon> {
    if data.len() < BEACON_MAGIC.len() || data.len() > MAX_BEACON_BYTES {
        return Err(Error::malformed("LAN beacon size out of bounds"));
    }
    if &data[..BEACON_MAGIC.len()] != BEACON_MAGIC {
        return Err(Error::malformed("invalid LAN beacon magic"));
    }
    let msg: LanBeaconMsg = postcard::from_bytes(&data[BEACON_MAGIC.len()..])?;
    match msg {
        LanBeaconMsg::Announce { record } => {
            let verified = record.verify(now)?;
            Ok(DecodedBeacon::Announce {
                signed: record,
                record: verified,
            })
        }
        LanBeaconMsg::QueryPeer { peer } => Ok(DecodedBeacon::QueryPeer { peer }),
        LanBeaconMsg::AnnounceNameplate { nameplate, record } => {
            validate_nameplate(&nameplate)?;
            let verified = record.verify(now)?;
            Ok(DecodedBeacon::AnnounceNameplate {
                nameplate,
                signed: record,
                record: verified,
            })
        }
        LanBeaconMsg::QueryNameplate { nameplate } => {
            validate_nameplate(&nameplate)?;
            Ok(DecodedBeacon::QueryNameplate { nameplate })
        }
        LanBeaconMsg::AnnounceRelay { announcement } => {
            let verified = announcement.verify(now)?;
            Ok(DecodedBeacon::AnnounceRelay {
                signed: announcement,
                announcement: verified,
            })
        }
        LanBeaconMsg::QueryRelays => Ok(DecodedBeacon::QueryRelays),
    }
}

#[derive(Clone)]
struct CachedPeer {
    signed: SignedPeerRecord,
    seen_at: u64,
    expires_at: u64,
}

#[derive(Clone)]
struct CachedNameplate {
    signed: SignedPeerRecord,
    expires_at: u64,
}

#[derive(Clone)]
struct LocalNameplate {
    signed: SignedPeerRecord,
    expires_at: u64,
}

struct ReplyLimiter {
    window_start: Instant,
    window_count: u32,
    per_peer: HashMap<PeerId, Instant>,
    per_nameplate: HashMap<String, Instant>,
    min_interval: Duration,
}

impl ReplyLimiter {
    fn new(min_interval: Duration) -> Self {
        Self {
            window_start: Instant::now(),
            window_count: 0,
            per_peer: HashMap::new(),
            per_nameplate: HashMap::new(),
            min_interval,
        }
    }

    fn allow_global(&mut self, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.window_count = 0;
        }
        if self.window_count >= MAX_REPLIES_PER_SEC {
            return false;
        }
        self.window_count += 1;
        true
    }

    fn allow_peer(&mut self, peer: &PeerId) -> bool {
        let now = Instant::now();
        if !self.allow_global(now) {
            return false;
        }
        if let Some(prev) = self.per_peer.get(peer) {
            if now.duration_since(*prev) < self.min_interval {
                return false;
            }
        }
        if self.per_peer.len() > 1024 {
            let min_iv = self.min_interval;
            self.per_peer.retain(|_, t| now.duration_since(*t) < min_iv);
        }
        self.per_peer.insert(*peer, now);
        true
    }

    fn allow_nameplate(&mut self, nameplate: &str) -> bool {
        let now = Instant::now();
        if !self.allow_global(now) {
            return false;
        }
        if let Some(prev) = self.per_nameplate.get(nameplate) {
            if now.duration_since(*prev) < self.min_interval {
                return false;
            }
        }
        if self.per_nameplate.len() > 1024 {
            let min_iv = self.min_interval;
            self.per_nameplate
                .retain(|_, t| now.duration_since(*t) < min_iv);
        }
        self.per_nameplate.insert(nameplate.to_string(), now);
        true
    }
}

struct LanState {
    local_record: Option<SignedPeerRecord>,
    local_nameplates: HashMap<String, LocalNameplate>,
    local_relay: Option<(SignedRelayAnnouncement, u64)>,
    peers: HashMap<PeerId, CachedPeer>,
    nameplates: HashMap<String, CachedNameplate>,
    relays: HashMap<PeerId, (SignedRelayAnnouncement, RelayAnnouncement)>,
    limiter: ReplyLimiter,
}

impl LanState {
    fn prune(&mut self, now: u64, peer_ttl: u64, max_peers: usize) {
        self.peers
            .retain(|_, v| v.expires_at >= now && v.seen_at.saturating_add(peer_ttl) >= now);
        while self.peers.len() > max_peers {
            if let Some(oldest) = self
                .peers
                .iter()
                .min_by_key(|(_, v)| v.seen_at)
                .map(|(k, _)| *k)
            {
                self.peers.remove(&oldest);
            } else {
                break;
            }
        }
        self.nameplates.retain(|_, v| v.expires_at >= now);
        self.local_nameplates.retain(|_, v| v.expires_at >= now);
        self.relays.retain(|_, (_, a)| a.expires_at > now);
        if self
            .local_relay
            .as_ref()
            .is_some_and(|(_, exp)| *exp <= now)
        {
            self.local_relay = None;
        }
    }
}

/// Zero-config LAN discovery backend combining mDNS (`_fileshare._udp.local.`)
/// and a rate-limited UDP multicast/broadcast beacon fallback.
/// Where DNS-SD goes through the system (see [`crate::dnssd`]).
const SYSTEM_DNSSD: bool = cfg!(any(target_os = "ios", feature = "dnssd"));

/// LAN discovery through the system's DNS-SD service.
#[cfg(any(target_os = "ios", feature = "dnssd"))]
struct Bonjour {
    _browser: crate::dnssd::Browser,
    /// What this device advertises, by instance name.
    registered: Mutex<HashMap<String, crate::dnssd::Registration>>,
}

/// [`MDNS_SERVICE_TYPE`] as DNS-SD names it, without the domain.
#[cfg(any(target_os = "ios", feature = "dnssd"))]
fn dnssd_regtype() -> &'static str {
    MDNS_SERVICE_TYPE
        .trim_end_matches("local.")
        .trim_end_matches('.')
}

pub struct LanDiscovery {
    config: LanConfig,
    peer_id: PeerId,
    mdns: Option<ServiceDaemon>,
    #[cfg(any(target_os = "ios", feature = "dnssd"))]
    bonjour: Option<Bonjour>,
    socket: Option<Arc<UdpSocket>>,
    multicast_addr: Option<Ipv4Addr>,
    state: Arc<Mutex<LanState>>,
    notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
}

impl LanDiscovery {
    /// Start LAN discovery with `config` for `identity`.
    pub fn new(config: LanConfig, identity: &Identity) -> Result<Self> {
        let peer_id = identity.peer_id();
        let multicast_addr = if config.multicast_addr.trim().is_empty() {
            None
        } else {
            Some(
                config
                    .multicast_addr
                    .parse::<Ipv4Addr>()
                    .map_err(|e| Error::malformed(format!("invalid multicast_addr: {e}")))?,
            )
        };

        let mut mdns_err = None;
        let mdns = if config.enable_mdns && !SYSTEM_DNSSD {
            match ServiceDaemon::new() {
                Ok(d) => Some(d),
                Err(e) => {
                    tracing::warn!("mDNS daemon unavailable, falling back to UDP beacons: {e}");
                    mdns_err = Some(e.to_string());
                    None
                }
            }
        } else {
            None
        };

        let mut beacon_err = None;
        // iOS: multicast and broadcast sockets need an entitlement.
        let socket = if config.enable_beacon && !cfg!(target_os = "ios") {
            match bind_beacon_socket(
                config.beacon_port,
                multicast_addr,
                config.broadcast,
                config.multicast_loopback,
            ) {
                Ok(s) => Some(Arc::new(s)),
                Err(e) => {
                    tracing::warn!("LAN UDP beacon socket unavailable: {e}");
                    beacon_err = Some(e.to_string());
                    None
                }
            }
        } else {
            None
        };

        let state = Arc::new(Mutex::new(LanState {
            local_record: None,
            local_nameplates: HashMap::new(),
            local_relay: None,
            peers: HashMap::new(),
            nameplates: HashMap::new(),
            relays: HashMap::new(),
            limiter: ReplyLimiter::new(Duration::from_millis(config.min_query_reply_interval_ms)),
        }));
        let notify = Arc::new(Notify::new());

        #[cfg(any(target_os = "ios", feature = "dnssd"))]
        let bonjour = if config.enable_mdns {
            let (st, nt, cfg) = (state.clone(), notify.clone(), config.clone());
            let found = move |pairs: Vec<(String, String)>| {
                handle_txt(
                    pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                    peer_id,
                    &cfg,
                    &st,
                    &nt,
                );
            };
            match crate::dnssd::Browser::start(dnssd_regtype(), found) {
                Ok(browser) => Some(Bonjour {
                    _browser: browser,
                    registered: Mutex::new(HashMap::new()),
                }),
                Err(e) => {
                    tracing::warn!("Bonjour unavailable: {e}");
                    mdns_err = Some(e);
                    None
                }
            }
        } else {
            None
        };
        #[cfg(any(target_os = "ios", feature = "dnssd"))]
        let have_bonjour = bonjour.is_some();
        #[cfg(not(any(target_os = "ios", feature = "dnssd")))]
        let have_bonjour = false;

        if mdns.is_none() && socket.is_none() && !have_bonjour {
            return Err(Error::Other(format!(
                "LAN discovery could not start mDNS ({}) or UDP beacon ({})",
                mdns_err.unwrap_or_else(|| "disabled".into()),
                beacon_err.unwrap_or_else(|| "disabled".into())
            )));
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        if let Some(ref daemon) = mdns {
            match daemon.browse(MDNS_SERVICE_TYPE) {
                Ok(rx) => {
                    let st = state.clone();
                    let nt = notify.clone();
                    let mut sd = shutdown_rx.clone();
                    let cfg = config.clone();
                    let self_id = peer_id;
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = sd.changed() => break,
                                ev = rx.recv_async() => {
                                    match ev {
                                        Ok(ServiceEvent::ServiceResolved(info)) => {
                                            handle_mdns_resolved(
                                                &info,
                                                self_id,
                                                &cfg,
                                                &st,
                                                &nt,
                                            );
                                        }
                                        Ok(_) => {}
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                    });
                }
                Err(e) => tracing::warn!("mDNS browse failed: {e}"),
            }
        }

        if let Some(ref sock) = socket {
            let sock_rx = sock.clone();
            let st = state.clone();
            let nt = notify.clone();
            let mut sd = shutdown_rx.clone();
            let cfg = config.clone();
            let self_id = peer_id;
            let mcast = multicast_addr;
            tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_BEACON_BYTES + 1];
                loop {
                    tokio::select! {
                        _ = sd.changed() => break,
                        res = sock_rx.recv_from(&mut buf) => {
                            match res {
                                Ok((len, _from)) => {
                                    if len <= MAX_BEACON_BYTES {
                                        handle_beacon_datagram(
                                            &buf[..len],
                                            self_id,
                                            &cfg,
                                            &st,
                                            &nt,
                                            &sock_rx,
                                            mcast,
                                        ).await;
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!("LAN beacon recv error: {e}");
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }
                }
            });

            if config.announce_interval_secs > 0 {
                let sock_tx = sock.clone();
                let st = state.clone();
                let mut sd = shutdown_rx;
                let cfg = config.clone();
                let mcast = multicast_addr;
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(Duration::from_secs(
                        cfg.announce_interval_secs.max(1),
                    ));
                    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            _ = sd.changed() => break,
                            _ = tick.tick() => {
                                let (rec, nps, local_relay) = {
                                    let mut g = st.lock().unwrap();
                                    g.prune(now_secs(), cfg.peer_ttl_secs, cfg.max_cached_peers);
                                    let r = g.local_record.clone();
                                    let nps: Vec<(String, SignedPeerRecord)> = g
                                        .local_nameplates
                                        .iter()
                                        .map(|(k, v)| (k.clone(), v.signed.clone()))
                                        .collect();
                                    let lr = g.local_relay.as_ref().map(|(s, _)| s.clone());
                                    (r, nps, lr)
                                };
                                if let Some(announcement) = local_relay {
                                    if let Ok(pkt) = encode_beacon(&LanBeaconMsg::AnnounceRelay { announcement }) {
                                        send_beacon(&sock_tx, &pkt, cfg.beacon_port, mcast, cfg.broadcast).await;
                                    }
                                }
                                if let Some(record) = rec {
                                    if let Ok(pkt) = encode_beacon(&LanBeaconMsg::Announce { record }) {
                                        send_beacon(&sock_tx, &pkt, cfg.beacon_port, mcast, cfg.broadcast).await;
                                    }
                                }
                                for (nameplate, record) in nps {
                                    if let Ok(pkt) = encode_beacon(&LanBeaconMsg::AnnounceNameplate { nameplate, record }) {
                                        send_beacon(&sock_tx, &pkt, cfg.beacon_port, mcast, cfg.broadcast).await;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }

        Ok(Self {
            config,
            peer_id,
            mdns,
            #[cfg(any(target_os = "ios", feature = "dnssd"))]
            bonjour,
            socket,
            multicast_addr,
            state,
            notify,
            shutdown_tx,
        })
    }

    async fn send_msg(&self, msg: &LanBeaconMsg) {
        if let Some(ref sock) = self.socket {
            if let Ok(pkt) = encode_beacon(msg) {
                send_beacon(
                    sock,
                    &pkt,
                    self.config.beacon_port,
                    self.multicast_addr,
                    self.config.broadcast,
                )
                .await;
            }
        }
    }

    /// Announce our own relay over LAN UDP beacons.
    pub async fn announce_relay(&self, announcement: SignedRelayAnnouncement) -> Result<()> {
        let verified = announcement.verify(now_secs())?;
        {
            let mut g = self.state.lock().unwrap();
            g.local_relay = Some((announcement.clone(), verified.expires_at));
        }
        self.send_msg(&LanBeaconMsg::AnnounceRelay { announcement })
            .await;
        Ok(())
    }

    /// Query LAN peers for active relay announcements and wait up to `wait`.
    pub async fn discover_relays(&self, wait: Duration) -> Vec<RelayAnnouncement> {
        self.send_msg(&LanBeaconMsg::QueryRelays).await;
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        let now = now_secs();
        let mut g = self.state.lock().unwrap();
        g.prune(now, self.config.peer_ttl_secs, self.config.max_cached_peers);
        g.relays
            .values()
            .filter(|(_, a)| a.peer != self.peer_id)
            .map(|(_, a)| a.clone())
            .collect()
    }

    fn register_mdns_record(
        &self,
        record: &SignedPeerRecord,
        parsed: &PeerRecord,
        nameplate: Option<&str>,
    ) {
        let Ok(props) = encode_txt_pairs(record, nameplate) else {
            tracing::warn!("record too large for mDNS TXT, skipping mDNS register");
            return;
        };
        let instance_name = match nameplate {
            None => self.peer_id.to_string(),
            Some(np) => nameplate_instance(np),
        };
        let port = extract_port(parsed).unwrap_or(self.config.beacon_port);

        #[cfg(any(target_os = "ios", feature = "dnssd"))]
        if let Some(ref bonjour) = self.bonjour {
            let mut registered = bonjour.registered.lock().unwrap();
            let updated = registered.get(&instance_name).map(|r| r.update(&props));
            if !matches!(updated, Some(Ok(()))) {
                registered.remove(&instance_name);
                match crate::dnssd::Registration::new(&instance_name, dnssd_regtype(), port, &props)
                {
                    Ok(r) => {
                        registered.insert(instance_name, r);
                    }
                    Err(e) => tracing::debug!("Bonjour register failed: {e}"),
                }
            }
            return;
        }

        let Some(ref daemon) = self.mdns else {
            return;
        };
        let prop_refs: Vec<(&str, &str)> = props
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let host_name = format!("{}.local.", self.peer_id);

        match ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            (),
            port,
            prop_refs.as_slice(),
        ) {
            Ok(info) => {
                let info = info.enable_addr_auto();
                if let Err(e) = daemon.register(info) {
                    tracing::debug!("mDNS register failed: {e}");
                }
            }
            Err(e) => tracing::debug!("mDNS ServiceInfo build failed: {e}"),
        }
    }
}

/// The mDNS instance name advertising a nameplate.
fn nameplate_instance(np: &str) -> String {
    let candidate = format!("np-{np}");
    if candidate.len() <= 63 {
        candidate
    } else {
        let h = blake3::hash(np.as_bytes()).to_hex();
        format!("np-{}", &h[..16])
    }
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(ref daemon) = self.mdns {
            let _ = daemon.shutdown();
        }
    }
}

#[async_trait]
impl Discovery for LanDiscovery {
    fn name(&self) -> &'static str {
        "lan"
    }

    fn local_only(&self) -> bool {
        true
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let parsed = verify_now(record, Some(&self.peer_id))?;
        {
            let mut g = self.state.lock().unwrap();
            g.local_record = Some(record.clone());
        }
        self.register_mdns_record(record, &parsed, None);
        self.send_msg(&LanBeaconMsg::Announce {
            record: record.clone(),
        })
        .await;
        Ok(())
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        let now = now_secs();
        let cached = {
            let mut g = self.state.lock().unwrap();
            g.prune(now, self.config.peer_ttl_secs, self.config.max_cached_peers);
            g.peers.get(peer).map(|c| c.signed.clone())
        };

        let should_query = {
            let mut g = self.state.lock().unwrap();
            g.limiter.allow_peer(peer)
        };
        if should_query {
            self.send_msg(&LanBeaconMsg::QueryPeer { peer: *peer })
                .await;
        }

        if let Some(rec) = cached {
            return Ok(vec![rec]);
        }

        let wait = Duration::from_millis(self.config.lookup_wait_ms);
        if !wait.is_zero() {
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let notified = self.notify.notified();
                {
                    let mut g = self.state.lock().unwrap();
                    g.prune(
                        now_secs(),
                        self.config.peer_ttl_secs,
                        self.config.max_cached_peers,
                    );
                    if let Some(c) = g.peers.get(peer) {
                        return Ok(vec![c.signed.clone()]);
                    }
                }
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() || tokio::time::timeout(rem, notified).await.is_err() {
                    break;
                }
            }
        }

        let g = self.state.lock().unwrap();
        Ok(g.peers
            .get(peer)
            .map(|c| c.signed.clone())
            .into_iter()
            .collect())
    }

    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        validate_nameplate(nameplate)?;
        let parsed = verify_now(record, Some(&self.peer_id))?;
        let now = now_secs();
        let expires_at = parsed
            .expires_at
            .min(now.saturating_add(self.config.nameplate_ttl_secs));
        {
            let mut g = self.state.lock().unwrap();
            g.local_nameplates.insert(
                nameplate.to_string(),
                LocalNameplate {
                    signed: record.clone(),
                    expires_at,
                },
            );
        }
        self.register_mdns_record(record, &parsed, Some(nameplate));
        self.send_msg(&LanBeaconMsg::AnnounceNameplate {
            nameplate: nameplate.to_string(),
            record: record.clone(),
        })
        .await;
        Ok(())
    }

    async fn release_nameplate(&self, nameplate: &str) {
        let had = self
            .state
            .lock()
            .unwrap()
            .local_nameplates
            .remove(nameplate)
            .is_some();
        #[cfg(any(target_os = "ios", feature = "dnssd"))]
        if let Some(ref bonjour) = self.bonjour {
            bonjour
                .registered
                .lock()
                .unwrap()
                .remove(&nameplate_instance(nameplate));
        }
        if let (true, Some(daemon)) = (had, self.mdns.as_ref()) {
            let _ = daemon.unregister(&format!(
                "{}.{MDNS_SERVICE_TYPE}",
                nameplate_instance(nameplate)
            ));
        }
    }

    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        validate_nameplate(nameplate)?;
        let now = now_secs();
        let cached = {
            let mut g = self.state.lock().unwrap();
            g.prune(now, self.config.peer_ttl_secs, self.config.max_cached_peers);
            g.nameplates.get(nameplate).map(|c| c.signed.clone())
        };

        let should_query = {
            let mut g = self.state.lock().unwrap();
            g.limiter.allow_nameplate(nameplate)
        };
        if should_query {
            self.send_msg(&LanBeaconMsg::QueryNameplate {
                nameplate: nameplate.to_string(),
            })
            .await;
        }

        if let Some(rec) = cached {
            return Ok(vec![rec]);
        }

        let wait = Duration::from_millis(self.config.lookup_wait_ms);
        if !wait.is_zero() {
            let deadline = tokio::time::Instant::now() + wait;
            loop {
                let notified = self.notify.notified();
                {
                    let mut g = self.state.lock().unwrap();
                    g.prune(
                        now_secs(),
                        self.config.peer_ttl_secs,
                        self.config.max_cached_peers,
                    );
                    if let Some(c) = g.nameplates.get(nameplate) {
                        return Ok(vec![c.signed.clone()]);
                    }
                }
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() || tokio::time::timeout(rem, notified).await.is_err() {
                    break;
                }
            }
        }

        let g = self.state.lock().unwrap();
        Ok(g.nameplates
            .get(nameplate)
            .map(|c| c.signed.clone())
            .into_iter()
            .collect())
    }

    async fn nearby(&self) -> Result<Vec<SignedPeerRecord>> {
        let now = now_secs();
        let mut g = self.state.lock().unwrap();
        g.prune(now, self.config.peer_ttl_secs, self.config.max_cached_peers);
        Ok(g.peers
            .iter()
            .filter(|(id, _)| *id != &self.peer_id)
            .map(|(_, c)| c.signed.clone())
            .collect())
    }
}

fn handle_mdns_resolved(
    info: &mdns_sd::ResolvedService,
    self_id: PeerId,
    cfg: &LanConfig,
    state: &Arc<Mutex<LanState>>,
    notify: &Arc<Notify>,
) {
    let pairs = info.get_properties().iter().map(|p| (p.key(), p.val_str()));
    handle_txt(pairs, self_id, cfg, state, notify);
}

/// A peer's TXT record, found by mDNS or Bonjour.
fn handle_txt<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    self_id: PeerId,
    cfg: &LanConfig,
    state: &Arc<Mutex<LanState>>,
    notify: &Arc<Notify>,
) {
    let now = now_secs();
    let Ok((signed, record, nameplate)) = decode_txt_pairs(pairs, now) else {
        return;
    };
    if record.peer == self_id {
        return;
    }

    let mut g = state.lock().unwrap();
    g.prune(now, cfg.peer_ttl_secs, cfg.max_cached_peers);
    if let Some(np) = nameplate {
        let expires_at = record
            .expires_at
            .min(now.saturating_add(cfg.nameplate_ttl_secs));
        g.nameplates.insert(
            np,
            CachedNameplate {
                signed: signed.clone(),
                expires_at,
            },
        );
    }
    insert_peer_if_newer(&mut g.peers, record.peer, signed, record.expires_at, now);
    notify.notify_waiters();
}

async fn handle_beacon_datagram(
    data: &[u8],
    self_id: PeerId,
    cfg: &LanConfig,
    state: &Arc<Mutex<LanState>>,
    notify: &Arc<Notify>,
    sock: &UdpSocket,
    mcast: Option<Ipv4Addr>,
) {
    let now = now_secs();
    let Ok(decoded) = decode_beacon(data, now) else {
        return;
    };

    let reply: Option<LanBeaconMsg> = match decoded {
        DecodedBeacon::Announce { signed, record } => {
            if record.peer != self_id {
                let mut g = state.lock().unwrap();
                g.prune(now, cfg.peer_ttl_secs, cfg.max_cached_peers);
                insert_peer_if_newer(&mut g.peers, record.peer, signed, record.expires_at, now);
                notify.notify_waiters();
            }
            None
        }
        DecodedBeacon::AnnounceNameplate {
            nameplate,
            signed,
            record,
        } => {
            if record.peer != self_id {
                let mut g = state.lock().unwrap();
                g.prune(now, cfg.peer_ttl_secs, cfg.max_cached_peers);
                let expires_at = record
                    .expires_at
                    .min(now.saturating_add(cfg.nameplate_ttl_secs));
                g.nameplates
                    .insert(nameplate, CachedNameplate { signed, expires_at });
                notify.notify_waiters();
            }
            None
        }
        DecodedBeacon::QueryPeer { peer } => {
            if peer == self_id {
                let mut g = state.lock().unwrap();
                if g.limiter.allow_peer(&peer) {
                    g.local_record
                        .clone()
                        .map(|record| LanBeaconMsg::Announce { record })
                } else {
                    None
                }
            } else {
                None
            }
        }
        DecodedBeacon::QueryNameplate { nameplate } => {
            let mut g = state.lock().unwrap();
            g.prune(now, cfg.peer_ttl_secs, cfg.max_cached_peers);
            if g.limiter.allow_nameplate(&nameplate) {
                g.local_nameplates
                    .get(&nameplate)
                    .map(|np| LanBeaconMsg::AnnounceNameplate {
                        nameplate,
                        record: np.signed.clone(),
                    })
            } else {
                None
            }
        }
        DecodedBeacon::AnnounceRelay {
            signed,
            announcement,
        } => {
            if announcement.peer != self_id {
                let mut g = state.lock().unwrap();
                g.prune(now, cfg.peer_ttl_secs, cfg.max_cached_peers);
                let replace = g
                    .relays
                    .get(&announcement.peer)
                    .is_none_or(|(_, prev)| announcement.ts > prev.ts);
                if replace {
                    g.relays.insert(announcement.peer, (signed, announcement));
                    notify.notify_waiters();
                }
            }
            None
        }
        DecodedBeacon::QueryRelays => {
            let mut g = state.lock().unwrap();
            g.prune(now, cfg.peer_ttl_secs, cfg.max_cached_peers);
            g.local_relay
                .as_ref()
                .map(|(signed, _)| LanBeaconMsg::AnnounceRelay {
                    announcement: signed.clone(),
                })
        }
    };

    if let Some(msg) = reply {
        if let Ok(pkt) = encode_beacon(&msg) {
            send_beacon(sock, &pkt, cfg.beacon_port, mcast, cfg.broadcast).await;
        }
    }
}

fn insert_peer_if_newer(
    peers: &mut HashMap<PeerId, CachedPeer>,
    peer: PeerId,
    signed: SignedPeerRecord,
    expires_at: u64,
    now: u64,
) {
    let new_seq = signed.verify(now).map(|r| r.seq).unwrap_or(0);
    if let Some(existing) = peers.get(&peer) {
        let old_seq = existing.signed.verify(now).map(|r| r.seq).unwrap_or(0);
        if old_seq > new_seq {
            return;
        }
    }
    peers.insert(
        peer,
        CachedPeer {
            signed,
            seen_at: now,
            expires_at,
        },
    );
}

fn extract_port(record: &PeerRecord) -> Option<u16> {
    for addr in &record.addresses {
        if let Ok(sa) = addr.rest().parse::<SocketAddr>() {
            return Some(sa.port());
        }
        if let Some((_, port_str)) = addr.rest().rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return Some(port);
            }
        }
    }
    None
}

fn bind_beacon_socket(
    port: u16,
    multicast: Option<Ipv4Addr>,
    broadcast: bool,
    loopback: bool,
) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    let _ = sock.set_reuse_port(true);
    sock.set_nonblocking(true)?;
    if broadcast {
        let _ = sock.set_broadcast(true);
    }
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    sock.bind(&bind_addr.into())?;

    if let Some(mcast) = multicast {
        let _ = sock.set_multicast_loop_v4(loopback);
        if sock
            .join_multicast_v4(&mcast, &Ipv4Addr::UNSPECIFIED)
            .is_err()
        {
            if let Err(e) = sock.join_multicast_v4(&mcast, &Ipv4Addr::LOCALHOST) {
                tracing::debug!("LAN join_multicast_v4 failed on both 0.0.0.0 and 127.0.0.1: {e}");
            }
        }
    }

    let std_sock: StdUdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

async fn send_beacon(
    sock: &UdpSocket,
    pkt: &[u8],
    port: u16,
    multicast: Option<Ipv4Addr>,
    broadcast: bool,
) {
    if let Some(mcast) = multicast {
        let target = SocketAddrV4::new(mcast, port);
        let _ = sock.send_to(pkt, target).await;
    }
    if broadcast {
        let target = SocketAddrV4::new(Ipv4Addr::BROADCAST, port);
        let _ = sock.send_to(pkt, target).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::transport::Address;

    fn make_record(id: &Identity, n_addrs: usize, expires_at: u64) -> SignedPeerRecord {
        let addrs = (0..n_addrs)
            .map(|i| {
                Address::new(format!("quic://192.168.1.{}:{}", (i % 250) + 1, 4433 + i)).unwrap()
            })
            .collect();
        PeerRecord {
            peer: id.peer_id(),
            seq: 100,
            expires_at,
            name: Some("alice-laptop".to_string()),
            handle: None,
            addresses: addrs,
        }
        .sign(id)
        .unwrap()
    }

    #[test]
    fn txt_roundtrip_multi_chunk_and_limits() {
        let id = Identity::generate();
        let now = now_secs();
        // Enough addresses to span multiple 235-char TXT chunks.
        let signed = make_record(&id, 20, now + 3600);
        let pairs = encode_txt_pairs(&signed, Some("482913")).unwrap();

        // Every key=val must obey RFC 6763 <= 255 bytes.
        for (k, v) in &pairs {
            assert!(k.len() + 1 + v.len() <= 255, "TXT entry too long: {k}");
        }
        assert!(pairs.iter().any(|(k, _)| k == "r1"));

        let refs = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        let (dec_signed, dec_rec, dec_np) = decode_txt_pairs(refs, now).unwrap();
        assert_eq!(dec_signed, signed);
        assert_eq!(dec_rec.peer, id.peer_id());
        assert_eq!(dec_np.as_deref(), Some("482913"));

        // Reject expired record.
        assert!(decode_txt_pairs(
            pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            now + 4000
        )
        .is_err());

        // Reject forged signature.
        let mut forged = signed.clone();
        forged.sig[0] ^= 0xff;
        let forged_pairs = encode_txt_pairs(&forged, None).unwrap();
        assert!(decode_txt_pairs(
            forged_pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            now
        )
        .is_err());

        // Reject oversized chunk count.
        let bad_n = vec![("v", "2"), ("n", "99"), ("r0", "AAAA")];
        assert!(decode_txt_pairs(bad_n, now).is_err());
    }

    #[test]
    fn beacon_roundtrip_forged_and_expired_rejection() {
        let id = Identity::generate();
        let now = now_secs();
        let signed = make_record(&id, 3, now + 600);

        let pkt = encode_beacon(&LanBeaconMsg::Announce {
            record: signed.clone(),
        })
        .unwrap();
        match decode_beacon(&pkt, now).unwrap() {
            DecodedBeacon::Announce { signed: s, record } => {
                assert_eq!(s, signed);
                assert_eq!(record.peer, id.peer_id());
            }
            other => panic!("unexpected decoded beacon: {other:?}"),
        }

        // Nameplate roundtrip.
        let np_pkt = encode_beacon(&LanBeaconMsg::AnnounceNameplate {
            nameplate: "918273".to_string(),
            record: signed.clone(),
        })
        .unwrap();
        assert!(matches!(
            decode_beacon(&np_pkt, now).unwrap(),
            DecodedBeacon::AnnounceNameplate { nameplate, .. } if nameplate == "918273"
        ));

        // Expired rejected.
        assert!(decode_beacon(&pkt, now + 700).is_err());

        // Tampered record rejected.
        let mut bad_rec = signed.clone();
        bad_rec.bytes[0] ^= 1;
        let bad_pkt = encode_beacon(&LanBeaconMsg::Announce { record: bad_rec }).unwrap();
        assert!(decode_beacon(&bad_pkt, now).is_err());

        // Oversized packet rejected.
        let giant = vec![0u8; MAX_BEACON_BYTES + 1];
        assert!(decode_beacon(&giant, now).is_err());

        // Invalid nameplate rejected.
        assert!(encode_beacon(&LanBeaconMsg::QueryNameplate {
            nameplate: "bad/nameplate!".to_string()
        })
        .is_err());
    }

    #[test]
    fn cache_prunes_expired_and_oversized_entries() {
        let now = now_secs();
        let mut st = LanState {
            local_record: None,
            local_nameplates: HashMap::new(),
            local_relay: None,
            peers: HashMap::new(),
            nameplates: HashMap::new(),
            relays: HashMap::new(),
            limiter: ReplyLimiter::new(Duration::from_millis(50)),
        };

        let id1 = Identity::generate();
        let id2 = Identity::generate();
        let id3 = Identity::generate();
        let rec1 = make_record(&id1, 1, now + 100);
        let rec2 = make_record(&id2, 1, now + 100);
        let rec3 = make_record(&id3, 1, now + 100);

        st.peers.insert(
            id1.peer_id(),
            CachedPeer {
                signed: rec1,
                seen_at: now - 120,
                expires_at: now + 100,
            },
        );
        st.peers.insert(
            id2.peer_id(),
            CachedPeer {
                signed: rec2,
                seen_at: now - 10,
                expires_at: now + 100,
            },
        );
        st.peers.insert(
            id3.peer_id(),
            CachedPeer {
                signed: rec3,
                seen_at: now,
                expires_at: now + 100,
            },
        );

        // id1 expired by peer_ttl (60s); max_peers=1 evicts older id2 leaving id3.
        st.prune(now, 60, 1);
        assert!(!st.peers.contains_key(&id1.peer_id()));
        assert!(!st.peers.contains_key(&id2.peer_id()));
        assert!(st.peers.contains_key(&id3.peer_id()));
    }
}
