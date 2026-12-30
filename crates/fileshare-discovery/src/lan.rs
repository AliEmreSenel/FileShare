//! Zero-config LAN discovery via mDNS/DNS-SD (`_fileshare._udp.local.`)
//! with a rate-limited UDP multicast/broadcast beacon fallback (default port 53317).
//!
//! A device says who it is so that only its contacts can tell, unless it's
//! discoverable ([`fileshare_core::hidden`]).

use crate::{
    common::{
        validate_nameplate, verify_now, RelayAnnouncement, SignedRelayAnnouncement,
        RELAY_ANNOUNCE_TTL_SECS,
    },
    config::LanConfig,
};
use async_trait::async_trait;
use data_encoding::BASE64URL_NOPAD;
#[cfg(kani)]
use fileshare_core::engine::small::HashMap;
use fileshare_core::{
    discovery::{Discovery, PeerRecord, SignedPeerRecord},
    hidden::{self, Circle, Said},
    store::now_secs,
    Error, Identity, PeerId, Result,
};
use futures::stream::{self, BoxStream};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
#[cfg(not(kani))]
use std::collections::HashMap;
use std::{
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
const BEACON_MAGIC: &[u8; 4] = b"FSL5";
/// Maximum UDP beacon datagram size accepted from the network.
pub const MAX_BEACON_BYTES: usize = 10 * 1024;
/// Maximum length of a single TXT value chunk (key `r99=` is 4 bytes -> <= 255 total).
const TXT_CHUNK_LEN: usize = 235;
/// Maximum number of TXT chunks allowed for a single peer record.
const MAX_TXT_CHUNKS: usize = 36;
/// What a device said is good for this long while mDNS has it. It says so
/// again well before.
const LISTED_SECS: u64 = 3600;
const DAY_SECS: u64 = 24 * 3600;

/// UDP multicast/broadcast beacon messages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LanBeaconMsg {
    Announce(Said),
    /// See [`hidden::ask_for`].
    QueryPeer(#[serde(with = "serde_bytes")] Vec<u8>),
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
    /// For this device.
    QueryPeer,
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

/// Encode what a device says (and optional nameplate) into RFC 6763 TXT key/value pairs.
///
/// Each pair obeys the 255-byte TXT string limit (`len(key) + 1 + len(value) <= 255`).
pub fn encode_txt_pairs(said: &Said, nameplate: Option<&str>) -> Result<Vec<(String, String)>> {
    if let Some(np) = nameplate {
        validate_nameplate(np)?;
    }
    let b64 = BASE64URL_NOPAD.encode(&postcard::to_stdvec(said)?);
    let chunks: Vec<&str> = b64
        .as_bytes()
        .chunks(TXT_CHUNK_LEN)
        .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
        .collect();
    if chunks.is_empty() || chunks.len() > MAX_TXT_CHUNKS {
        return Err(Error::malformed("record too large for mDNS TXT"));
    }

    let mut props = Vec::with_capacity(chunks.len() + 3);
    props.push(("v".to_string(), "5".to_string()));
    props.push(("n".to_string(), chunks.len().to_string()));
    if let Some(np) = nameplate {
        props.push(("np".to_string(), np.to_string()));
    }
    for (idx, chunk) in chunks.into_iter().enumerate() {
        props.push((format!("r{idx}"), chunk.to_string()));
    }
    Ok(props)
}

/// What a device says (and optional nameplate), from TXT pairs.
pub fn decode_txt_pairs<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(Said, Option<String>)> {
    let mut map: HashMap<&'a str, &'a str> = HashMap::new();
    for (k, v) in pairs {
        if map.len() > MAX_TXT_CHUNKS + 8 {
            return Err(Error::malformed("too many TXT properties"));
        }
        map.insert(k, v);
    }

    if map.get("v").copied() != Some("5") {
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
    Ok((postcard::from_bytes(&raw)?, nameplate))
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

/// Parse and cryptographically verify a UDP beacon packet, as `me` who
/// recognises those in `circle`. It was said just now, whatever time it was
/// there.
pub fn decode_beacon(data: &[u8], circle: &Circle, me: &PeerId) -> Result<DecodedBeacon> {
    let unknown = || Error::Auth("from or for someone else".into());
    if data.len() < BEACON_MAGIC.len() || data.len() > MAX_BEACON_BYTES {
        return Err(Error::malformed("LAN beacon size out of bounds"));
    }
    if &data[..BEACON_MAGIC.len()] != BEACON_MAGIC {
        return Err(Error::malformed("invalid LAN beacon magic"));
    }
    let msg: LanBeaconMsg = postcard::from_bytes(&data[BEACON_MAGIC.len()..])?;
    match msg {
        LanBeaconMsg::Announce(said) => {
            let (signed, record) = circle.hear(said).ok_or_else(unknown)?;
            Ok(DecodedBeacon::Announce { signed, record })
        }
        LanBeaconMsg::QueryPeer(question) => match hidden::asks_for(&question, me) {
            true => Ok(DecodedBeacon::QueryPeer),
            false => Err(unknown()),
        },
        LanBeaconMsg::AnnounceNameplate { nameplate, record } => {
            validate_nameplate(&nameplate)?;
            let verified = record.verify(0)?;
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
            let verified = announcement.verify(0)?;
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
    /// How long it's of use after that.
    long: u64,
}

impl<K: Clone + Ord + std::hash::Hash, T> Heard<K, T> {
    /// Only what's of use at `now`.
    fn prune(&mut self, now: u64) {
        self.0.retain(|_, e| {
            // The clock may have been put back.
            e.at = e.at.min(now);
            now - e.at <= e.long
        });
    }

    /// Keep `it`, and `max` at most: those heard of last. Gives the one that had to go.
    fn add(&mut self, about: K, it: T, now: u64, long: u64, max: usize) -> Option<T> {
        self.prune(now);
        self.0.insert(about.clone(), Entry { it, at: now, long });
        if self.0.len() <= max.max(1) {
            return None;
        }
        let oldest = self.0.iter().min_by_key(|(k, e)| (e.at, **k == about));
        let oldest = oldest.map(|(k, _)| k.clone())?;
        self.0.remove(&oldest).map(|e| e.it)
    }
}

/// Who is nearby.
#[derive(Clone)]
struct Near {
    /// What each said last, and its number.
    peers: Heard<PeerId, (u64, SignedPeerRecord)>,
    /// Those that mDNS has, by what they're called there: it says when one is
    /// gone. It tells of each once.
    listed: Heard<String, PeerId>,
}

impl Near {
    fn prune(&mut self, now: u64) {
        self.peers.prune(now);
        self.listed.prune(now);
    }

    fn get(&self, peer: &PeerId) -> Option<SignedPeerRecord> {
        Some(self.peers.0.get(peer)?.it.1.clone())
    }

    /// `peer` said that, with the number `seq`. Whether it's something new, or
    /// nothing if it's older than what's known.
    fn hear(
        &mut self,
        peer: PeerId,
        seq: u64,
        said: SignedPeerRecord,
        now: u64,
        cfg: &LanConfig,
    ) -> Option<bool> {
        self.prune(now);
        let known = self.peers.0.get(&peer).map(|e| e.it.0);
        if known > Some(seq) {
            return None;
        }
        let long = match self.is_listed(&peer) {
            true => LISTED_SECS,
            false => cfg.peer_ttl_secs,
        };
        let max = cfg.max_cached_peers;
        self.peers.add(peer, (seq, said), now, long, max);
        Some(known < Some(seq))
    }

    /// mDNS has a device, until it says otherwise.
    fn list(&mut self, name: String, peer: PeerId, now: u64, cfg: &LanConfig) {
        // The name may have been another's.
        self.unlist(&name, cfg.peer_ttl_secs);
        let max = cfg.max_cached_peers;
        if let Some(other) = self.listed.add(name, peer, now, u64::MAX, max) {
            self.unlisted(other, cfg.peer_ttl_secs);
        }
        if let Some(known) = self.peers.0.get_mut(&peer) {
            (known.at, known.long) = (now, LISTED_SECS);
        }
    }

    /// mDNS doesn't have it any more.
    fn unlist(&mut self, name: &str, ttl: u64) {
        if let Some(was) = self.listed.0.remove(name) {
            self.unlisted(was.it, ttl);
        }
    }

    /// Unless it's listed by another name, it's there as long as it's heard.
    fn unlisted(&mut self, peer: PeerId, ttl: u64) {
        let listed = self.is_listed(&peer);
        if let Some(known) = self.peers.0.get_mut(&peer).filter(|_| !listed) {
            known.long = known.long.min(ttl);
        }
    }

    fn is_listed(&self, peer: &PeerId) -> bool {
        self.listed.0.values().any(|e| e.it == *peer)
    }
}

/// What is asked for on the network.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    near: Near,
    /// Those that can't be told: who they are may be known later.
    unknown: Heard<String, Said>,
    local_record: Option<SignedPeerRecord>,
    local_nameplates: HashMap<String, (SignedPeerRecord, Instant)>,
    mdns: Option<ServiceDaemon>,
    #[cfg(any(target_os = "ios", feature = "dnssd"))]
    bonjour: Option<Arc<Bonjour>>,
    #[cfg(test)]
    unregistered: Vec<String>,
    local_relay: Option<(SignedRelayAnnouncement, u64)>,
    nameplates: Heard<String, SignedPeerRecord>,
    relays: Heard<PeerId, RelayAnnouncement>,
    limiter: Limiter,
}

impl LanState {
    fn new(min_interval: Duration) -> Self {
        Self {
            appearing: broadcast::channel(64).0,
            near: Near {
                peers: Heard(HashMap::new()),
                listed: Heard(HashMap::new()),
            },
            unknown: Heard(HashMap::new()),
            local_record: None,
            local_nameplates: HashMap::new(),
            mdns: None,
            #[cfg(any(target_os = "ios", feature = "dnssd"))]
            bonjour: None,
            #[cfg(test)]
            unregistered: Vec::new(),
            local_relay: None,
            nameplates: Heard(HashMap::new()),
            relays: Heard(HashMap::new()),
            limiter: Limiter {
                last: HashMap::new(),
                min_interval,
            },
        }
    }

    /// How this device says who it is now.
    fn said(&self, circle: &Circle, me: &PeerId) -> Option<Said> {
        circle.say(self.local_record.as_ref()?, me).ok()
    }

    fn prune(&mut self, now: u64) {
        self.prune_at(now, Instant::now());
    }

    fn prune_at(&mut self, now: u64, at: Instant) {
        self.near.prune(now);
        self.nameplates.prune(now);
        self.relays.prune(now);
        self.unknown.prune(now);
        let mdns = self.mdns.as_ref();
        #[cfg(any(target_os = "ios", feature = "dnssd"))]
        let bonjour = self.bonjour.as_deref();
        #[cfg(test)]
        let unregistered = &mut self.unregistered;
        self.local_nameplates.retain(|np, (_, until)| {
            if *until > at {
                true
            } else {
                let inst = nameplate_instance(np);
                unregister_instance(
                    mdns,
                    #[cfg(any(target_os = "ios", feature = "dnssd"))]
                    bonjour,
                    &inst,
                );
                #[cfg(test)]
                unregistered.push(inst);
                false
            }
        });
        self.local_relay.take_if(|(_, until)| *until <= now);
    }

    /// mDNS doesn't have it any more.
    fn unlist(&mut self, name: &str, ttl: u64) {
        self.unknown.0.remove(name);
        self.near.unlist(name, ttl);
    }

    /// We've come to know of someone who may be here already.
    fn recognise(&mut self, me: PeerId, circle: &Circle, cfg: &LanConfig, now: u64) {
        let all = self.unknown.0.iter();
        let known = all.filter_map(|(name, e)| Some((name.clone(), circle.hear(e.it.clone())?)));
        for (name, (signed, record)) in known.collect::<Vec<_>>() {
            self.unknown.0.remove(&name);
            let peer = record.peer;
            let heard = DecodedBeacon::Announce { signed, record };
            self.hear(heard, me, circle, cfg, now, Instant::now());
            self.near.list(name, peer, now, cfg);
        }
    }

    /// Something verified was heard on the network, at `now`: whether it is
    /// news about another device, and what to answer.
    fn hear(
        &mut self,
        heard: DecodedBeacon,
        me: PeerId,
        circle: &Circle,
        cfg: &LanConfig,
        now: u64,
        at: Instant,
    ) -> (bool, Option<LanBeaconMsg>) {
        self.prune_at(now, at);
        let max = cfg.max_cached_peers;
        let answer = match heard {
            DecodedBeacon::Announce { signed, record } => {
                let (peer, seq) = (record.peer, record.seq);
                if peer == me {
                    return (false, None);
                }
                let taken = self.near.hear(peer, seq, signed, now, cfg);
                if taken == Some(true) {
                    let _ = self.appearing.send(peer);
                }
                return (taken.is_some(), None);
            }
            DecodedBeacon::AnnounceNameplate {
                nameplate,
                signed,
                record,
            } => {
                if record.peer == me {
                    return (false, None);
                }
                let long = cfg.nameplate_ttl_secs;
                self.nameplates.add(nameplate, signed, now, long, max);
                return (true, None);
            }
            DecodedBeacon::AnnounceRelay { announcement, .. } => {
                let known = self.relays.0.get(&announcement.peer);
                if announcement.peer == me || known.is_some_and(|e| e.it.ts > announcement.ts) {
                    return (false, None);
                }
                let (peer, long) = (announcement.peer, RELAY_ANNOUNCE_TTL_SECS);
                self.relays.add(peer, announcement, now, long, max);
                return (true, None);
            }
            DecodedBeacon::QueryPeer => {
                let said = self.said(circle, &me);
                said.map(|said| (Asked::Peer(me), LanBeaconMsg::Announce(said)))
            }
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
    /// What follows from this only this device can know.
    secret: [u8; 32],
    circle: Arc<Circle>,
    /// What it's called in mDNS now.
    called: Mutex<String>,
    mdns: Option<ServiceDaemon>,
    #[cfg(any(target_os = "ios", feature = "dnssd"))]
    bonjour: Option<Arc<Bonjour>>,
    socket: Option<Arc<UdpSocket>>,
    multicast_addr: Option<Ipv4Addr>,
    state: Arc<Mutex<LanState>>,
    notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
}

impl LanDiscovery {
    /// Start LAN discovery with `config` for `identity`, which recognises
    /// those in `circle`.
    pub fn new(config: LanConfig, identity: &Identity, circle: Arc<Circle>) -> Result<Self> {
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
            let (st, nt, known) = (state.clone(), notify.clone(), circle.clone());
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
                    &known,
                    &cfg,
                    &st,
                    &nt,
                );
            };
            match crate::dnssd::Browser::start(dnssd_regtype(), found) {
                Ok(browser) => Some(Arc::new(Bonjour {
                    _browser: browser,
                    registered: Mutex::new(HashMap::new()),
                })),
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

        {
            let mut g = state.lock().unwrap();
            g.mdns = mdns.clone();
            #[cfg(any(target_os = "ios", feature = "dnssd"))]
            {
                g.bonjour = bonjour.clone();
            }
        }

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
                    let circle = circle.clone();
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
                                                &circle,
                                                &cfg,
                                                &st,
                                                &nt,
                                            );
                                        }
                                        Ok(ServiceEvent::ServiceRemoved(_, name)) => {
                                            let mut state = st.lock().unwrap();
                                            state.unlist(&name, cfg.peer_ttl_secs);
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
            let known = circle.clone();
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
                                            &known,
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
                let circle = circle.clone();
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
                                    let r = g.said(&circle, &peer_id);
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
                                if let Some(said) = rec {
                                    if let Ok(pkt) = encode_beacon(&LanBeaconMsg::Announce(said)) {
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
            secret: blake3::derive_key("fileshare v5 mdns name", &identity.seed()),
            circle,
            called: Mutex::default(),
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

    /// What this device is called in mDNS: not its ID, and something else
    /// the next day and in other networks.
    fn instance_now(&self) -> String {
        let mut hash = blake3::Hasher::new_keyed(&self.secret);
        hash.update(&(now_secs() / DAY_SECS).to_le_bytes());
        for (ip, _) in fileshare_core::interface::broadcasts() {
            hash.update(&ip.octets());
        }
        hash.finalize().to_hex()[..32].into()
    }

    fn unregister(&self, instance: &str) {
        unregister_instance(
            self.mdns.as_ref(),
            #[cfg(any(target_os = "ios", feature = "dnssd"))]
            self.bonjour.as_deref(),
            instance,
        );
    }

    fn register_mdns_record(&self, said: &Said, parsed: &PeerRecord, nameplate: Option<&str>) {
        let Ok(props) = encode_txt_pairs(said, nameplate) else {
            tracing::warn!("record too large for mDNS TXT, skipping mDNS register");
            return;
        };
        let called = self.instance_now();
        let before = std::mem::replace(&mut *self.called.lock().unwrap(), called.clone());
        if !before.is_empty() && before != called {
            self.unregister(&before);
        }
        let host_name = format!("{called}.local.");
        let instance_name = nameplate.map_or(called, nameplate_instance);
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
        let said = self.circle.say(record, &self.peer_id)?;
        self.register_mdns_record(&said, &parsed, None);
        self.send_msg(&LanBeaconMsg::Announce(said)).await;
        Ok(())
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        self.circle.seek(*peer);
        let now = now_secs();
        let cached = {
            let mut g = self.state.lock().unwrap();
            g.recognise(self.peer_id, &self.circle, &self.config, now);
            g.prune(now);
            g.near.get(peer)
        };

        let should_query = {
            let mut g = self.state.lock().unwrap();
            g.limiter.allow(Asked::Peer(*peer), Instant::now())
        };
        if should_query {
            self.send_msg(&LanBeaconMsg::QueryPeer(hidden::ask_for(peer)?))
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
                    if let Some(rec) = g.near.get(peer) {
                        return Ok(vec![rec]);
                    }
                }
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                if rem.is_zero() || tokio::time::timeout(rem, notified).await.is_err() {
                    break;
                }
            }
        }

        Ok((self.state.lock().unwrap().near.get(peer).into_iter()).collect())
    }

    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        validate_nameplate(nameplate)?;
        let parsed = verify_now(record, Some(&self.peer_id))?;
        let ttl = parsed
            .expires_at
            .saturating_sub(now_secs())
            .min(self.config.nameplate_ttl_secs);
        let until = Instant::now() + Duration::from_secs(ttl);
        {
            let mut g = self.state.lock().unwrap();
            g.local_nameplates
                .insert(nameplate.to_string(), (record.clone(), until));
            self.register_mdns_record(&Said::Open(record.clone()), &parsed, Some(nameplate));
        }
        self.send_msg(&LanBeaconMsg::AnnounceNameplate {
            nameplate: nameplate.to_string(),
            record: record.clone(),
        })
        .await;
        Ok(())
    }

    async fn release_nameplate(&self, nameplate: &str) {
        let mut g = self.state.lock().unwrap();
        g.local_nameplates.remove(nameplate);
        // Always unregister from mDNS under the same lock so an expired prune
        // cannot race with a fresh publish of the same nameplate.
        self.unregister(&nameplate_instance(nameplate));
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
        Ok(g.near.peers.0.values().map(|e| e.it.1.clone()).collect())
    }
}

fn unregister_instance(
    mdns: Option<&ServiceDaemon>,
    #[cfg(any(target_os = "ios", feature = "dnssd"))] bonjour: Option<&Bonjour>,
    instance: &str,
) {
    #[cfg(any(target_os = "ios", feature = "dnssd"))]
    if let Some(bonjour) = bonjour {
        bonjour.registered.lock().unwrap().remove(instance);
    }
    if let Some(daemon) = mdns {
        let _ = daemon.unregister(&format!("{instance}.{MDNS_SERVICE_TYPE}"));
    }
}

fn handle_mdns_resolved(
    info: &mdns_sd::ResolvedService,
    self_id: PeerId,
    circle: &Circle,
    cfg: &LanConfig,
    state: &Arc<Mutex<LanState>>,
    notify: &Arc<Notify>,
) {
    let pairs = info.get_properties().iter().map(|p| (p.key(), p.val_str()));
    let listed = Some(info.get_fullname());
    handle_txt(listed, pairs, self_id, circle, cfg, state, notify);
}

/// A peer's TXT record, found by mDNS, which has it as `listed`, or Bonjour.
fn handle_txt<'a>(
    listed: Option<&str>,
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    self_id: PeerId,
    circle: &Circle,
    cfg: &LanConfig,
    state: &Arc<Mutex<LanState>>,
    notify: &Arc<Notify>,
) {
    let now = now_secs();
    let Ok((said, nameplate)) = decode_txt_pairs(pairs) else {
        return;
    };
    let Some((signed, record)) = circle.hear(said.clone()) else {
        if let Some(name) = listed {
            let (mut g, max) = (state.lock().unwrap(), cfg.max_cached_peers);
            g.unknown.add(name.into(), said, now, LISTED_SECS, max);
        }
        return;
    };
    let listed = listed.filter(|_| nameplate.is_none() && record.peer != self_id);
    let peer = record.peer;
    let mut g = state.lock().unwrap();
    let named = nameplate.map(|nameplate| DecodedBeacon::AnnounceNameplate {
        nameplate,
        signed: signed.clone(),
        record: record.clone(),
    });
    for heard in (named.into_iter()).chain([DecodedBeacon::Announce { signed, record }]) {
        if g.hear(heard, self_id, circle, cfg, now, Instant::now()).0 {
            notify.notify_waiters();
        }
    }
    if let Some(name) = listed {
        g.unknown.0.remove(name);
        g.near.list(name.into(), peer, now, cfg);
    }
}

async fn handle_beacon_datagram(
    data: &[u8],
    self_id: PeerId,
    circle: &Circle,
    cfg: &LanConfig,
    state: &Arc<Mutex<LanState>>,
    notify: &Arc<Notify>,
    sock: &UdpSocket,
    mcast: Option<Ipv4Addr>,
) {
    let now = now_secs();
    let Ok(decoded) = decode_beacon(data, circle, &self_id) else {
        return;
    };

    let (news, reply) = {
        let mut g = state.lock().unwrap();
        g.hear(decoded, self_id, circle, cfg, now, Instant::now())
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
        let circle = Circle::default();
        let open = |signed: &SignedPeerRecord| Said::Open(signed.clone());
        let pairs = encode_txt_pairs(&open(&signed), Some("482913")).unwrap();

        // Every key=val must obey RFC 6763 <= 255 bytes.
        for (k, v) in &pairs {
            assert!(k.len() + 1 + v.len() <= 255, "TXT entry too long: {k}");
        }
        assert!(pairs.iter().any(|(k, _)| k == "r1"));

        let refs = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str()));
        let (said, dec_np) = decode_txt_pairs(refs).unwrap();
        let (dec_signed, dec_rec) = circle.hear(said).unwrap();
        assert_eq!(dec_signed, signed);
        assert_eq!(dec_rec.peer, id.peer_id());
        assert_eq!(dec_np.as_deref(), Some("482913"));

        // Reject forged signature.
        let mut forged = signed.clone();
        forged.sig[0] ^= 0xff;
        assert!(circle.hear(open(&forged)).is_none());

        // The longest there can be fits when it's hidden, too.
        let long = make_record(&id, 64, now + 3600);
        let said = circle.say(&long, &id.peer_id()).unwrap();
        encode_txt_pairs(&said, None).unwrap();
        encode_beacon(&LanBeaconMsg::Announce(said)).unwrap();

        // Reject oversized chunk count.
        let bad_n = vec![("v", "5"), ("n", "99"), ("r0", "AAAA")];
        assert!(decode_txt_pairs(bad_n).is_err());
    }

    /// One who heard of `id`, and of a code of theirs, at `now`.
    fn heard_at(now: u64, id: &Identity, expires_at: u64) -> (LanState, LanConfig) {
        let (mut state, cfg) = (LanState::new(Duration::ZERO), LanConfig::default());
        let (circle, me) = (Circle::default(), Identity::generate().peer_id());
        let signed = make_record(id, 1, expires_at);
        let record = signed.verify(0).unwrap();
        let code = DecodedBeacon::AnnounceNameplate {
            nameplate: "482913".into(),
            signed: signed.clone(),
            record: record.clone(),
        };
        for heard in [code, DecodedBeacon::Announce { signed, record }] {
            assert!(state.hear(heard, me, &circle, &cfg, now, Instant::now()).0);
        }
        (state, cfg)
    }

    /// Whatever time it is there: a code is heard of now.
    #[test]
    fn a_wrong_clock_does_not_hide_a_code() {
        let now = 1_000_000;
        let (mut state, cfg) = heard_at(now, &Identity::generate(), now - 7200);
        state.prune(now + cfg.nameplate_ttl_secs);
        assert_eq!(state.nameplates.0.len(), 1);
        state.prune(now + cfg.nameplate_ttl_secs + 1);
        assert!(state.nameplates.0.is_empty());
    }

    /// Just after it started, a computer may have been wrong about the time.
    #[test]
    fn who_left_is_gone_also_if_the_clock_is_put_back() {
        let (now, right) = (1_000_000, 900_000);
        let (mut state, cfg) = heard_at(now, &Identity::generate(), now);
        state.prune(right);
        assert_eq!(state.near.peers.0.len(), 1);
        state.prune(right + cfg.peer_ttl_secs + 1);
        assert!(state.near.peers.0.is_empty() && state.nameplates.0.len() == 1);
    }

    /// Whoever isn't listed any more, because another has that name or there are too many, says no
    /// goodbye: only as long as it's heard it's there.
    #[test]
    fn who_is_not_listed_is_not_kept_for_long() {
        let (now, id) = (1_000_000, Identity::generate());
        let other = Identity::generate().peer_id();
        for name in ["a", "b"] {
            let (mut state, mut cfg) = heard_at(now, &id, now);
            cfg.max_cached_peers = 1;
            state.near.list("a".into(), id.peer_id(), now, &cfg);
            state.prune(now + LISTED_SECS);
            assert_eq!(state.near.peers.0.len(), 1);
            state.near.list(name.into(), other, now, &cfg);
            state.prune(now + cfg.peer_ttl_secs + 1);
            assert!(state.near.peers.0.is_empty(), "{name}");
        }
    }

    #[test]
    fn beacon_roundtrip_and_forged_rejection() {
        let id = Identity::generate();
        let now = now_secs();
        let signed = make_record(&id, 3, now + 600);

        let (circle, me) = (Circle::default(), Identity::generate().peer_id());
        let decode_beacon = |data: &[u8]| decode_beacon(data, &circle, &me);
        let open = |record| encode_beacon(&LanBeaconMsg::Announce(Said::Open(record))).unwrap();
        match decode_beacon(&open(signed.clone())).unwrap() {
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
            decode_beacon(&np_pkt).unwrap(),
            DecodedBeacon::AnnounceNameplate { nameplate, .. } if nameplate == "918273"
        ));

        // Tampered record rejected.
        let mut bad_rec = signed.clone();
        bad_rec.bytes[0] ^= 1;
        assert!(decode_beacon(&open(bad_rec)).is_err());

        // Only who it's for gets a question, and nobody can tell for whom it is.
        let ask = |peer| encode_beacon(&LanBeaconMsg::QueryPeer(hidden::ask_for(peer).unwrap()));
        assert_eq!(
            decode_beacon(&ask(&me).unwrap()).unwrap(),
            DecodedBeacon::QueryPeer
        );
        assert!(decode_beacon(&ask(&id.peer_id()).unwrap()).is_err());

        // Oversized packet rejected.
        let giant = vec![0u8; MAX_BEACON_BYTES + 1];
        assert!(decode_beacon(&giant).is_err());

        // Invalid nameplate rejected.
        assert!(encode_beacon(&LanBeaconMsg::QueryNameplate {
            nameplate: "bad/nameplate!".to_string()
        })
        .is_err());
    }

    #[tokio::test]
    async fn local_nameplate_survives_wall_clock_step_and_expires_monotonically() {
        let id = Identity::generate();
        let cfg = LanConfig {
            enable_mdns: false,
            enable_beacon: true,
            beacon_port: 0,
            announce_interval_secs: 0,
            nameplate_ttl_secs: 60,
            ..LanConfig::default()
        };
        let lan = LanDiscovery::new(cfg, &id, Arc::default()).unwrap();
        let now = now_secs();
        let rec = make_record(&id, 1, now + 600);
        lan.publish_nameplate("654321", &rec).await.unwrap();

        // A forward step in the wall clock must not drop an active local nameplate.
        {
            let mut g = lan.state.lock().unwrap();
            g.prune(now + 3600);
            assert!(
                g.local_nameplates.contains_key("654321"),
                "wall-clock step forward killed active local nameplate"
            );
            // A backward wall-clock step must not keep it alive past its monotonic TTL,
            // and pruning inside hear() must immediately unregister the mDNS instance.
            let after_ttl = Instant::now() + Duration::from_secs(61);
            let circle = Circle::default();
            g.hear(
                DecodedBeacon::QueryRelays,
                id.peer_id(),
                &circle,
                &lan.config,
                now.saturating_sub(3600),
                after_ttl,
            );
            assert!(
                !g.local_nameplates.contains_key("654321"),
                "wall-clock step backward kept expired local nameplate alive"
            );
            assert_eq!(g.unregistered, vec![nameplate_instance("654321")]);
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use std::cmp::PartialEq as Same;

    fn same(a: &PeerId, b: &PeerId) -> bool {
        a.0[0] == b.0[0]
    }

    fn same_name(a: &str, b: &str) -> bool {
        a.as_bytes()[0] == b.as_bytes()[0]
    }

    fn any_peer() -> PeerId {
        PeerId([kani::any_where(|p| *p < 3); 32])
    }

    fn any_name() -> String {
        let letter = kani::any_where(|n: &u8| *n < 3);
        unsafe { String::from_utf8_unchecked(vec![letter]) }
    }

    fn nothing() -> SignedPeerRecord {
        SignedPeerRecord {
            bytes: Vec::new(),
            sig: Vec::new(),
        }
    }

    /// For two at most.
    fn any_config() -> LanConfig {
        LanConfig {
            multicast_addr: String::new(),
            peer_ttl_secs: kani::any(),
            max_cached_peers: kani::any_where(|max| *max <= 2),
            ..Default::default()
        }
    }

    fn any_heard<K: Ord, T>(
        key: impl Fn() -> K,
        it: impl Fn() -> T,
        long: impl Fn() -> u64,
    ) -> Heard<K, T> {
        let one = || {
            let (it, at, long) = (it(), kani::any(), long());
            kani::any::<bool>().then(|| (key(), Entry { it, at, long }))
        };
        let (a, b) = (one(), one());
        if let (Some((a, _)), Some((b, _))) = (&a, &b) {
            kani::assume(a != b);
        }
        Heard(HashMap::of([a, b, None]))
    }

    /// Any that's valid for one of all devices there are.
    fn any_near(cfg: &LanConfig, who: &PeerId) -> Near {
        let near = Near {
            peers: any_heard(any_peer, || (kani::any(), nothing()), kani::any),
            listed: any_heard(any_name, any_peer, || u64::MAX),
        };
        kani::assume(is_valid(&near, cfg, who));
        near
    }

    /// Never more than allowed. Whoever is shown was heard of, and isn't for longer after that than
    /// it may be: only one that mDNS has is for more than a moment.
    fn is_valid(near: &Near, cfg: &LanConfig, who: &PeerId) -> bool {
        let max = cfg.max_cached_peers.max(1);
        let long = match near.is_listed(who) {
            true => cfg.peer_ttl_secs.max(LISTED_SECS),
            false => cfg.peer_ttl_secs,
        };
        let few = near.peers.0.len() <= max && near.listed.0.len() <= max;
        few && near.peers.0.get(who).is_none_or(|e| e.long <= long)
    }

    /// Whatever is heard is kept. Of the others only those go whose time is over, or the one that
    /// was heard of first, if there are too many. If the clock was put back, whatever seems to be
    /// from later is there as long as if it was heard now.
    #[kani::proof]
    #[kani::unwind(4)]
    fn the_last_are_kept() {
        let (mut heard, now) = (any_heard(kani::any, kani::any, kani::any), kani::any());
        let max = kani::any_where(|max: &usize| *max <= 2);
        kani::assume(heard.0.len() <= max.max(1));
        let (key, it, long): (u8, u8, u64) = kani::any();
        // One of all there are.
        let who = kani::any();
        let known = |heard: &Heard<u8, u8>| heard.0.get(&who).map(|e| (e.it, e.at, e.long));
        let was = known(&heard);
        let gone = heard.add(key, it, now, long, max);
        let is = known(&heard);
        assert!(heard.0.len() <= max.max(1));
        if who == key {
            assert!(is == Some((it, now, long)));
            return kani::cover!(was.is_some() && heard.0.len() == 2);
        }
        let seen = was.map(|(it, at, long)| (it, at.min(now), long));
        let Some((its, at, _)) = seen.filter(|(_, at, long)| now - at <= *long) else {
            assert!(is.is_none());
            return kani::cover!(was.is_some(), "its time is over");
        };
        assert!(is == seen || is.is_none() && gone == Some(its));
        if is.is_none() {
            assert!(heard.0.values().all(|e| e.at >= at));
            kani::cover!(true, "there are too many");
        }
        kani::cover!(is != was, "the clock was put back");
    }

    /// Of what it says only what's newest counts, and it's there from now on.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<PeerId as Same>::eq, same)]
    #[kani::stub(<str as Same>::eq, same_name)]
    fn who_says_something_is_near() {
        let (cfg, who) = (any_config(), any_peer());
        let (mut near, now) = (any_near(&cfg, &who), kani::any());
        let (peer, seq) = (any_peer(), kani::any());
        near.prune(now);
        let its = |near: &Near| near.peers.0.get(&who).map(|e| (e.it.0, e.at));
        let known = its(&near);
        let news = near.hear(peer, seq, nothing(), now, &cfg);
        assert!(is_valid(&near, &cfg, &who));
        if who != peer {
            return kani::cover!(its(&near) != known, "another has to go");
        }
        let Some(news) = news else {
            assert!(its(&near) == known && known.is_some_and(|(old, _)| old > seq));
            return kani::cover!(true, "it's from before");
        };
        assert!(its(&near) == Some((seq, now)));
        assert!(known.is_none_or(|(old, _)| if news { old < seq } else { old == seq }));
        kani::cover!(!news, "again");
        kani::cover!(news && known.is_some(), "something new");
        kani::cover!(news && known.is_none(), "it wasn't there");
    }

    /// Whoever had that name before, or had to go for it, is as if it had said goodbye.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<PeerId as Same>::eq, same)]
    #[kani::stub(<str as Same>::eq, same_name)]
    fn it_is_listed() {
        let (cfg, who) = (any_config(), any_peer());
        let mut near = any_near(&cfg, &who);
        let (peer, was) = (any_peer(), near.is_listed(&who));
        near.list(any_name(), peer, kani::any(), &cfg);
        let is = near.is_listed(&who);
        assert!(is_valid(&near, &cfg, &who) && (is || who != peer));
        kani::cover!(is && !was);
        kani::cover!(was && !is && near.peers.0.contains_key(&who));
    }

    /// Whoever has no other name is there only as long as it's heard.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<PeerId as Same>::eq, same)]
    #[kani::stub(<str as Same>::eq, same_name)]
    fn it_says_goodbye() {
        let (cfg, who) = (any_config(), any_peer());
        let (mut near, name) = (any_near(&cfg, &who), any_name());
        let its = near.listed.0.get(&name).is_some_and(|e| e.it == who);
        near.unlist(&name, cfg.peer_ttl_secs);
        assert!(is_valid(&near, &cfg, &who) && !near.listed.0.contains_key(&name));
        kani::cover!(its && near.is_listed(&who), "it has another name");
        kani::cover!(its && !near.is_listed(&who) && near.peers.0.contains_key(&who));
    }

    /// Wherever the clock is put.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(<PeerId as Same>::eq, same)]
    #[kani::stub(<str as Same>::eq, same_name)]
    fn time_goes_by() {
        let (cfg, who) = (any_config(), any_peer());
        let (mut near, now) = (any_near(&cfg, &who), kani::any());
        near.prune(now);
        assert!(is_valid(&near, &cfg, &who));
        let its = near.peers.0.get(&who).map(|e| (e.at, e.long));
        assert!(its.is_none_or(|(at, long)| at <= now && now - at <= long));
        kani::cover!(
            its.is_some_and(|(at, _)| at == now),
            "maybe the clock was put back"
        );
        kani::cover!(its.is_none());
    }
}
