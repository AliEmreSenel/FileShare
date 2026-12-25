//! Zero-config LAN discovery via mDNS/DNS-SD (`_fileshare._udp.local.`)
//! with a rate-limited UDP multicast/broadcast beacon fallback (default port 53317).

use crate::{
    common::{
        decode_and_verify_record, encode_signed_record, validate_nameplate, verify_now,
        RelayAnnouncement, SignedRelayAnnouncement, RELAY_ANNOUNCE_TTL_SECS,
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
use futures::stream::{self, BoxStream};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket as StdUdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{
        broadcast::{self, error::RecvError},
        watch, Notify,
    },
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

/// Things heard of, by whom or what they are about.
#[derive(Clone)]
struct Heard<K, T>(HashMap<K, Entry<T>>);

#[derive(Clone)]
struct Entry<T> {
    it: T,
    at: u64,
    /// No use after this.
    until: u64,
}

impl<K: Clone + Eq + std::hash::Hash, T> Heard<K, T> {
    /// Keep `it`, and of all others at most `max`: those heard of last.
    fn add(&mut self, about: K, it: T, now: u64, until: u64, max: usize) {
        self.0.insert(about.clone(), Entry { it, at: now, until });
        while self.0.len() > max.max(1) {
            let oldest = self.0.iter().min_by_key(|(k, e)| (e.at, **k == about));
            let Some(oldest) = oldest.map(|(k, _)| k.clone()) else {
                return;
            };
            self.0.remove(&oldest);
        }
    }
}

/// What is asked for on the network.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Asked {
    Peer(PeerId),
    Nameplate(String),
    Relays,
}

/// When each thing was last asked for or answered: not all the time.
#[derive(Clone)]
struct Limiter {
    last: HashMap<Asked, Instant>,
    min_interval: Duration,
}

impl Limiter {
    fn allow(&mut self, what: Asked, now: Instant) -> bool {
        let every = self.min_interval;
        self.last.retain(|_, at| now.duration_since(*at) < every);
        if self.last.contains_key(&what) {
            return false;
        }
        self.last.insert(what, now);
        true
    }
}

#[derive(Clone)]
struct LanState {
    /// Devices that weren't there a moment ago, or have a new record.
    appearing: broadcast::Sender<PeerId>,
    /// Those that mDNS has, which says when one is gone. It tells of each once.
    listed: Heard<PeerId, ()>,
    local_record: Option<SignedPeerRecord>,
    local_nameplates: HashMap<String, (SignedPeerRecord, u64)>,
    local_relay: Option<(SignedRelayAnnouncement, u64)>,
    peers: Heard<PeerId, (SignedPeerRecord, PeerRecord)>,
    nameplates: Heard<String, SignedPeerRecord>,
    relays: Heard<PeerId, RelayAnnouncement>,
    limiter: Limiter,
}

impl LanState {
    fn new(min_interval: Duration) -> Self {
        Self {
            appearing: broadcast::channel(64).0,
            listed: Heard(HashMap::new()),
            local_record: None,
            local_nameplates: HashMap::new(),
            local_relay: None,
            peers: Heard(HashMap::new()),
            nameplates: Heard(HashMap::new()),
            relays: Heard(HashMap::new()),
            limiter: Limiter {
                last: HashMap::new(),
                min_interval,
            },
        }
    }

    fn prune(&mut self, now: u64) {
        self.peers.0.retain(|_, e| e.until >= now);
        self.nameplates.0.retain(|_, e| e.until >= now);
        self.relays.0.retain(|_, e| e.until >= now);
        self.local_nameplates.retain(|_, (_, until)| *until >= now);
        self.local_relay.take_if(|(_, until)| *until <= now);
    }

    /// mDNS has a device, until it says otherwise.
    fn list(&mut self, peer: PeerId, now: u64, max: usize) {
        self.listed.add(peer, (), now, u64::MAX, max);
        if let Some(known) = self.peers.0.get_mut(&peer) {
            known.until = known.it.1.expires_at;
        }
    }

    /// mDNS doesn't have it any more: it's there as long as it's heard.
    fn unlist(&mut self, peer: &PeerId, ttl: u64) {
        self.listed.0.remove(peer);
        if let Some(known) = self.peers.0.get_mut(peer) {
            known.until = known.until.min(known.at.saturating_add(ttl));
        }
    }

    /// Something verified was heard on the network, at `now`: whether it is
    /// news about another device, and what to answer.
    fn hear(
        &mut self,
        heard: DecodedBeacon,
        me: PeerId,
        cfg: &LanConfig,
        now: u64,
        at: Instant,
    ) -> (bool, Option<LanBeaconMsg>) {
        self.prune(now);
        let max = cfg.max_cached_peers;
        let answer = match heard {
            DecodedBeacon::Announce { signed, record } => {
                let known = self.peers.0.get(&record.peer);
                if record.peer == me || known.is_some_and(|e| e.it.1.seq > record.seq) {
                    return (false, None);
                }
                if known.is_none_or(|e| e.it.1.seq < record.seq) {
                    let _ = self.appearing.send(record.peer);
                }
                let until = match self.listed.0.contains_key(&record.peer) {
                    true => record.expires_at,
                    false => (record.expires_at).min(now.saturating_add(cfg.peer_ttl_secs)),
                };
                self.peers
                    .add(record.peer, (signed, record), now, until, max);
                return (true, None);
            }
            DecodedBeacon::AnnounceNameplate {
                nameplate,
                signed,
                record,
            } => {
                if record.peer == me {
                    return (false, None);
                }
                let until = (record.expires_at).min(now.saturating_add(cfg.nameplate_ttl_secs));
                self.nameplates.add(nameplate, signed, now, until, max);
                return (true, None);
            }
            DecodedBeacon::AnnounceRelay { announcement, .. } => {
                let known = self.relays.0.get(&announcement.peer);
                if announcement.peer == me || known.is_some_and(|e| e.it.ts > announcement.ts) {
                    return (false, None);
                }
                // The first second it's no longer valid is `expires_at`.
                let until =
                    (announcement.expires_at.saturating_sub(1)).min(now + RELAY_ANNOUNCE_TTL_SECS);
                self.relays
                    .add(announcement.peer, announcement, now, until, max);
                return (true, None);
            }
            // What others are asked for is theirs to answer, and doesn't
            // count towards what we may.
            DecodedBeacon::QueryPeer { peer } if peer == me => {
                let record = self.local_record.clone();
                record.map(|record| (Asked::Peer(me), LanBeaconMsg::Announce { record }))
            }
            DecodedBeacon::QueryPeer { .. } => None,
            DecodedBeacon::QueryNameplate { nameplate } => {
                let ours = self.local_nameplates.get(&nameplate);
                ours.map(|(record, _)| record.clone()).map(|record| {
                    let asked = Asked::Nameplate(nameplate.clone());
                    (asked, LanBeaconMsg::AnnounceNameplate { nameplate, record })
                })
            }
            DecodedBeacon::QueryRelays => {
                let ours = self.local_relay.as_ref().map(|(relay, _)| relay.clone());
                ours.map(|announcement| {
                    (Asked::Relays, LanBeaconMsg::AnnounceRelay { announcement })
                })
            }
        };
        let answer = answer.filter(|(asked, _)| self.limiter.allow(asked.clone(), at));
        (false, answer.map(|(_, answer)| answer))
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

        let every = Duration::from_millis(config.min_query_reply_interval_ms);
        let state = Arc::new(Mutex::new(LanState::new(every)));
        let notify = Arc::new(Notify::new());

        #[cfg(any(target_os = "ios", feature = "dnssd"))]
        let bonjour = if config.enable_mdns {
            let (st, nt) = (state.clone(), notify.clone());
            // They're told of only as often.
            let cfg = LanConfig {
                peer_ttl_secs: (config.peer_ttl_secs)
                    .max(crate::dnssd::Browser::REFRESH.as_secs() * 5 / 2),
                ..config.clone()
            };
            let found = move |pairs: Vec<(String, String)>| {
                handle_txt(
                    None,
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
                                        Ok(ServiceEvent::ServiceRemoved(_, name)) => {
                                            if let Some(peer) = instance(&name) {
                                                let mut state = st.lock().unwrap();
                                                state.unlist(&peer, cfg.peer_ttl_secs);
                                            }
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
                                    g.prune(now_secs());
                                    let r = g.local_record.clone();
                                    let nps: Vec<(String, SignedPeerRecord)> = g
                                        .local_nameplates
                                        .iter()
                                        .map(|(k, (record, _))| (k.clone(), record.clone()))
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
        g.prune(now);
        g.relays.0.values().map(|e| e.it.clone()).collect()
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
            g.prune(now);
            g.peers.0.get(peer).map(|e| e.it.0.clone())
        };

        let should_query = {
            let mut g = self.state.lock().unwrap();
            g.limiter.allow(Asked::Peer(*peer), Instant::now())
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
                    g.prune(now_secs());
                    if let Some(e) = g.peers.0.get(peer) {
                        return Ok(vec![e.it.0.clone()]);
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
            .0
            .get(peer)
            .map(|e| e.it.0.clone())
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
            g.local_nameplates
                .insert(nameplate.to_string(), (record.clone(), expires_at));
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
            g.prune(now);
            g.nameplates.0.get(nameplate).map(|e| e.it.clone())
        };

        let should_query = {
            let mut g = self.state.lock().unwrap();
            let asked = Asked::Nameplate(nameplate.into());
            g.limiter.allow(asked, Instant::now())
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
                    g.prune(now_secs());
                    if let Some(e) = g.nameplates.0.get(nameplate) {
                        return Ok(vec![e.it.clone()]);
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
            .0
            .get(nameplate)
            .map(|e| e.it.clone())
            .into_iter()
            .collect())
    }

    fn appearing(&self) -> BoxStream<'static, PeerId> {
        let appearing = self.state.lock().unwrap().appearing.subscribe();
        Box::pin(stream::unfold(appearing, |mut appearing| async {
            loop {
                match appearing.recv().await {
                    Ok(peer) => return Some((peer, appearing)),
                    Err(RecvError::Lagged(_)) => {}
                    Err(RecvError::Closed) => return None,
                }
            }
        }))
    }

    async fn nearby(&self) -> Result<Vec<SignedPeerRecord>> {
        let now = now_secs();
        let mut g = self.state.lock().unwrap();
        g.prune(now);
        Ok(g.peers.0.values().map(|e| e.it.0.clone()).collect())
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
    let listed = instance(info.get_fullname());
    handle_txt(listed, pairs, self_id, cfg, state, notify);
}

/// Which device says it's `fullname`, if it isn't a nameplate.
fn instance(fullname: &str) -> Option<PeerId> {
    fullname.split('.').next()?.parse().ok()
}

/// A peer's TXT record, found by mDNS, which has it as `listed`, or Bonjour.
fn handle_txt<'a>(
    listed: Option<PeerId>,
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
    let mut g = state.lock().unwrap();
    let named = nameplate.map(|nameplate| DecodedBeacon::AnnounceNameplate {
        nameplate,
        signed: signed.clone(),
        record: record.clone(),
    });
    let listed = listed.filter(|peer| *peer == record.peer && *peer != self_id);
    for heard in (named.into_iter()).chain([DecodedBeacon::Announce { signed, record }]) {
        if g.hear(heard, self_id, cfg, now, Instant::now()).0 {
            notify.notify_waiters();
        }
    }
    if let Some(peer) = listed {
        g.list(peer, now, cfg.max_cached_peers);
    }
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

    let (news, reply) = {
        let mut g = state.lock().unwrap();
        g.hear(decoded, self_id, cfg, now, Instant::now())
    };
    if news {
        notify.notify_waiters();
    }

    if let Some(msg) = reply {
        if let Ok(pkt) = encode_beacon(&msg) {
            send_beacon(sock, &pkt, cfg.beacon_port, mcast, cfg.broadcast).await;
        }
    }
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
        for (ip, _) in fileshare_core::interface::broadcasts() {
            let _ = sock.join_multicast_v4(&mcast, &ip);
        }
        let _ = sock.join_multicast_v4(&mcast, &Ipv4Addr::LOCALHOST);
    }

    let std_sock: StdUdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_sock)?)
}

/// Send `pkt` on every network this device is on. The system would choose one,
/// or none if it knows no way to the internet.
async fn send_beacon(
    sock: &UdpSocket,
    pkt: &[u8],
    port: u16,
    multicast: Option<Ipv4Addr>,
    broadcast: bool,
) {
    let mut from = fileshare_core::interface::broadcasts();
    if from.is_empty() {
        from.push((Ipv4Addr::LOCALHOST, None));
    }
    for (ip, all) in from {
        if let Some(group) = multicast {
            let sock = SockRef::from(sock);
            // Again each time: this network may be new.
            let _ = sock.join_multicast_v4(&group, &ip);
            let to = SocketAddrV4::new(group, port).into();
            if sock.set_multicast_if_v4(&ip).is_ok() {
                let _ = sock.send_to(pkt, &to);
            }
        }
        if let Some(all) = all.filter(|_| broadcast) {
            let _ = sock.send_to(pkt, SocketAddrV4::new(all, port)).await;
        }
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

    /// What can be heard on the network, and time going by.
    #[derive(Clone, Debug)]
    enum Act {
        Heard(DecodedBeacon),
        /// The same by mDNS.
        Listed(DecodedBeacon),
        /// It isn't there any more, says mDNS.
        Gone(PeerId),
        Wait(u64),
    }

    /// What was heard about one thing: when, how new it is, for how long it
    /// is of use, and what.
    type Told<'a, T> = Vec<(u64, u64, u64, &'a T)>;

    /// What is known about a thing was said about it, is still of use, and
    /// the newest there is. Only when as many others were heard of since as
    /// there is `room` for may it be forgotten, and never what came `last`.
    fn ideal<T: PartialEq + std::fmt::Debug>(
        known: Option<&T>,
        about: &Told<T>,
        others: &[u64],
        last: Option<&T>,
        room: usize,
        now: u64,
    ) {
        let forgotten = |(at, _, _, it): &(u64, u64, u64, &T)| {
            let since = others.iter().filter(|other| *other >= at).count();
            since >= room && !last.is_some_and(|last| std::ptr::eq(last, *it))
        };
        let known = known.map(|known| {
            let mut of_use = about.iter().filter(|(_, _, until, _)| *until >= now);
            let said = of_use.rfind(|(.., it)| *it == known);
            said.expect("nobody says so, or not any more")
        });
        let newest = about.iter().max_by_key(|(at, order, ..)| (order, at));
        if let Some(newest) = newest.filter(|n| n.2 >= now && !forgotten(n)) {
            assert_eq!(known.map(|k| k.3), Some(newest.3), "at {now}");
        }
        for told in about.iter().filter(|t| t.2 >= now && !forgotten(t)) {
            let newer = known.is_some_and(|k| told.1 > k.1);
            assert!(!newer, "{told:?} is newer than {known:?}, at {now}");
        }
    }

    /// Whatever is heard on the network, in any order: other devices, their
    /// codes and relays are known as [`ideal`] says, we answer for ourselves
    /// and for nobody else, and what others ask or say keeps us from neither.
    #[test]
    fn whatever_is_heard() {
        const ROOM: usize = 2;
        const START: u64 = 1_000_000;
        let every = Duration::from_millis(500);
        let cfg = LanConfig {
            max_cached_peers: ROOM,
            peer_ttl_secs: 60,
            nameplate_ttl_secs: 100,
            min_query_reply_interval_ms: every.as_millis() as u64,
            ..Default::default()
        };
        let ids: Vec<_> = (1..5).map(|i| Identity::from_seed([i; 32])).collect();
        let me = ids[0].peer_id();
        let record = |who: usize, seq, expires_at| {
            let record = PeerRecord {
                peer: ids[who].peer_id(),
                seq,
                expires_at,
                name: None,
                handle: None,
                addresses: Vec::new(),
            };
            (record.sign(&ids[who]).unwrap(), record)
        };
        let device = |who, seq, expires_at| {
            let (signed, record) = record(who, seq, expires_at);
            Act::Heard(DecodedBeacon::Announce { signed, record })
        };
        let code = |nameplate: &str, who, expires_at| {
            let (signed, record) = record(who, 1, expires_at);
            Act::Heard(DecodedBeacon::AnnounceNameplate {
                nameplate: nameplate.into(),
                signed,
                record,
            })
        };
        let relay = |who: usize, ts, expires_at| {
            let announcement = RelayAnnouncement {
                peer: ids[who].peer_id(),
                urls: vec!["wss://relay.example".into()],
                groups: Vec::new(),
                access: "open".into(),
                ts,
                expires_at,
            };
            Act::Heard(DecodedBeacon::AnnounceRelay {
                signed: announcement.sign(&ids[who]).unwrap(),
                announcement,
            })
        };
        let ask = |nameplate: &str| {
            Act::Heard(DecodedBeacon::QueryNameplate {
                nameplate: nameplate.into(),
            })
        };
        let peer = |who: usize| {
            Act::Heard(DecodedBeacon::QueryPeer {
                peer: ids[who].peer_id(),
            })
        };
        let long = START + 100_000;
        let by_mdns = |act| match act {
            Act::Heard(heard) => Act::Listed(heard),
            act => act,
        };
        let devices = vec![
            by_mdns(device(1, 2, long)),
            by_mdns(device(1, 1, START + 30)),
            Act::Gone(ids[1].peer_id()),
            device(0, 9, long),
            device(1, 1, START + 30),
            device(1, 2, long),
            device(1, 3, long),
            device(2, 1, long),
            device(3, 1, long),
            Act::Wait(30_000),
            Act::Wait(61_000),
        ];
        let codes = vec![
            code("our-code", 0, long),
            code("one", 1, long),
            code("one", 2, START + 30),
            code("two", 1, long),
            code("three", 3, long),
            Act::Wait(30_000),
            Act::Wait(101_000),
        ];
        let relays = vec![
            relay(0, 9, long),
            relay(1, 1, START + 30),
            relay(1, 2, long),
            relay(2, 1, long),
            relay(3, 1, long),
            Act::Wait(30_000),
            Act::Wait(7_201_000),
        ];
        let questions = vec![
            peer(0),
            peer(1),
            ask("our-code"),
            ask("one"),
            Act::Heard(DecodedBeacon::QueryRelays),
            Act::Wait(200),
            Act::Wait(300),
            Act::Wait(40_000),
        ];
        let some = [&devices[1..2], &codes[1..2], &relays[1..2], &questions[..3]].concat();
        let every_kind = [
            some,
            vec![
                by_mdns(device(1, 2, long)),
                Act::Wait(300),
                Act::Wait(61_000),
            ],
        ]
        .concat();

        // What we say of ourselves.
        let ours = record(0, 9, long).0;
        let our_code = record(0, 8, long).0;
        let Act::Heard(DecodedBeacon::AnnounceRelay {
            signed: our_relay, ..
        }) = relays[0].clone()
        else {
            unreachable!()
        };
        let mut start = LanState::new(every);
        start.local_record = Some(ours.clone());
        start.local_relay = Some((our_relay.clone(), START + 70));
        start
            .local_nameplates
            .insert("our-code".into(), (our_code.clone(), START + 50));

        let clock = Instant::now();
        let mut appearing = start.appearing.subscribe();
        for (acts, steps) in [
            (devices, 5),
            (codes, 5),
            (relays, 5),
            (questions, 6),
            (every_kind, 5),
        ] {
            // Every order of `steps` of them.
            let mut todo = vec![(start.clone(), Vec::<(u64, &Act)>::new(), 0u64, steps)];
            while let Some((state, before, ms, left)) = todo.pop() {
                for act in &acts {
                    let (mut state, mut past, mut ms) = (state.clone(), before.clone(), ms);
                    let now = START + ms / 1000;
                    // Decoding refuses what has expired.
                    let valid = match act {
                        Act::Heard(DecodedBeacon::Announce { record, .. })
                        | Act::Listed(DecodedBeacon::Announce { record, .. })
                        | Act::Heard(DecodedBeacon::AnnounceNameplate { record, .. }) => {
                            record.expires_at >= now
                        }
                        Act::Heard(DecodedBeacon::AnnounceRelay { announcement, .. }) => {
                            announcement.expires_at > now
                        }
                        _ => true,
                    };
                    if !valid {
                        continue;
                    }
                    state.prune(now);
                    let there = state.peers.clone();
                    let at = clock + Duration::from_millis(ms);
                    let answer = match act {
                        Act::Wait(more) => {
                            ms += more;
                            None
                        }
                        Act::Heard(heard) => state.hear(heard.clone(), me, &cfg, now, at).1,
                        Act::Listed(heard) => {
                            let DecodedBeacon::Announce { record, .. } = heard else {
                                unreachable!()
                            };
                            let answer = state.hear(heard.clone(), me, &cfg, now, at).1;
                            state.list(record.peer, now, ROOM);
                            answer
                        }
                        Act::Gone(peer) => {
                            state.unlist(peer, cfg.peer_ttl_secs);
                            None
                        }
                    };
                    // Those are told of that weren't there, or have news.
                    let told = std::iter::from_fn(|| appearing.try_recv().ok());
                    let new = match act {
                        Act::Heard(DecodedBeacon::Announce { record, .. })
                        | Act::Listed(DecodedBeacon::Announce { record, .. }) => {
                            let before = there.0.get(&record.peer);
                            let new = before.is_none_or(|e| e.it.1.seq < record.seq);
                            (new && record.peer != me).then_some(record.peer)
                        }
                        _ => None,
                    };
                    assert!(told.eq(new), "{past:?} {act:?}");
                    let now = START + ms / 1000;
                    let answer_for = |act: &Act| match act {
                        Act::Heard(DecodedBeacon::QueryPeer { peer }) if *peer == me => {
                            let record = ours.clone();
                            Some(LanBeaconMsg::Announce { record })
                        }
                        Act::Heard(DecodedBeacon::QueryNameplate { nameplate })
                            if nameplate == "our-code" && now <= START + 50 =>
                        {
                            Some(LanBeaconMsg::AnnounceNameplate {
                                nameplate: nameplate.clone(),
                                record: our_code.clone(),
                            })
                        }
                        Act::Heard(DecodedBeacon::QueryRelays) if now < START + 70 => {
                            let announcement = our_relay.clone();
                            Some(LanBeaconMsg::AnnounceRelay { announcement })
                        }
                        _ => None,
                    };
                    // The times it was answered, counted from the start.
                    let should = answer_for(act);
                    let mut answered = None;
                    if should.is_some() {
                        for (at, _) in past.iter().filter(|(_, a)| answer_for(a) == should) {
                            if answered.is_none_or(|last| at - last >= 500) {
                                answered = Some(*at);
                            }
                        }
                    }
                    let too_soon = answered.is_some_and(|last| ms - last < 500);
                    assert_eq!(answer, should.filter(|_| !too_soon), "{past:?} {act:?}");

                    if !matches!(act, Act::Wait(_)) {
                        past.push((ms, act));
                    }
                    state.prune(now);
                    let heard = past.iter().filter_map(|(at, act)| match act {
                        Act::Heard(heard) | Act::Listed(heard) => Some((START + at / 1000, heard)),
                        Act::Gone(_) | Act::Wait(_) => None,
                    });
                    // How long what a device said is of use: for a minute,
                    // and while mDNS has it.
                    let until = |said_at: u64, record: &PeerRecord| {
                        let alone = record.expires_at.min(said_at + 60);
                        let (mut until, mut has_it) = (0, false);
                        for (at, act) in &past {
                            let at = START + at / 1000;
                            if at > said_at && at > until {
                                break; // It was forgotten by then.
                            }
                            match act {
                                Act::Listed(DecodedBeacon::Announce { record: by, .. })
                                    if by.peer == record.peer =>
                                {
                                    has_it = true
                                }
                                Act::Gone(peer) if *peer == record.peer => has_it = false,
                                _ => {}
                            }
                            until = match has_it {
                                true => record.expires_at,
                                false => alone,
                            };
                        }
                        until
                    };
                    let (mut of_devices, mut of_codes, mut of_relays) =
                        (Vec::new(), Vec::new(), Vec::new());
                    for (order, (at, heard)) in heard.enumerate() {
                        match heard {
                            DecodedBeacon::Announce { signed, record } if record.peer != me => {
                                let until = until(at, record);
                                of_devices.push((record.peer, (at, record.seq, until, signed)));
                            }
                            DecodedBeacon::AnnounceNameplate {
                                nameplate,
                                signed,
                                record,
                            } if record.peer != me => {
                                let until = record.expires_at.min(at + 100);
                                of_codes.push((nameplate, (at, order as u64, until, signed)));
                            }
                            DecodedBeacon::AnnounceRelay { announcement, .. }
                                if announcement.peer != me =>
                            {
                                let until = (announcement.expires_at - 1).min(at + 7200);
                                let told = (at, announcement.ts, until, announcement);
                                of_relays.push((announcement.peer, told));
                            }
                            _ => {}
                        }
                    }
                    for id in &ids {
                        let id = id.peer_id();
                        let known = state.peers.0.get(&id).map(|e| &e.it.0);
                        all_told(known, &id, &of_devices, ROOM, now);
                        let known = state.relays.0.get(&id).map(|e| &e.it);
                        all_told(known, &id, &of_relays, ROOM, now);
                    }
                    for name in ["our-code", "one", "two", "three"].map(String::from) {
                        let known = state.nameplates.0.get(&name).map(|e| &e.it);
                        all_told(known, &&name, &of_codes, ROOM, now);
                    }
                    assert!(state.peers.0.len() <= ROOM);
                    assert!(state.relays.0.len() <= ROOM);
                    assert!(state.nameplates.0.len() <= ROOM);
                    if left > 1 {
                        todo.push((state, past, ms, left - 1));
                    }
                }
            }
        }
    }

    /// [`ideal`] for one thing, out of all that was heard.
    fn all_told<K: PartialEq, T: PartialEq + std::fmt::Debug>(
        known: Option<&T>,
        about: &K,
        told: &[(K, (u64, u64, u64, &T))],
        room: usize,
        now: u64,
    ) {
        let of = |k: &K| -> Told<T> {
            let of = told.iter().filter(|(about, _)| about == k);
            of.map(|(_, told)| *told).collect()
        };
        // When each of the others was last heard of.
        let mut others: Vec<(&K, u64)> = Vec::new();
        for (k, (at, ..)) in told.iter().filter(|(k, _)| k != about) {
            others.retain(|(other, _)| *other != k);
            others.push((k, *at));
        }
        let others: Vec<u64> = others.into_iter().map(|(_, at)| at).collect();
        let last = told.last().filter(|(k, _)| k == about);
        let last = last.map(|(_, (.., it))| *it);
        ideal(known, &of(about), &others, last, room, now);
    }
}
