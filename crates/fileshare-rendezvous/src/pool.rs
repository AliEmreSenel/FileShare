//! One relay transport for many relays.
//!
//! [`RelayPool`] owns a [`RendezvousClient`] per relay and routes each
//! `relay+ws(s)|quic://host[:port]/[<relay id>/]<peer id>` address to the client
//! for that host. *Home* relays are ones we stay connected to and advertise
//! (our rendezvous servers and any peer relays we use). Relays named only in
//! someone else's address are connected on demand and dropped when idle.
//!
//! An address may carry the relay's key before the peer id. The pool then
//! refuses a relay that answers with another key, so a peer relay found on a
//! public DHT cannot be impersonated at its address.

use crate::{
    client::{ClientConfig, RendezvousClient},
    pass::SignedRelayPass,
    proto::{HubFrame, Limits, ServerMsg, MAX_TEXT_FRAME_BYTES},
    quic::{client_tls_config, connect_quic, TungsteniteHubAdapter},
};
use async_trait::async_trait;
use fileshare_core::{
    id::PeerId,
    interface::Interface,
    transport::{Address, Link, Listener, Transport},
    Error, Identity, Result,
};
use futures::StreamExt;
use serde::Serialize;
use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tokio_tungstenite::{tungstenite::client::IntoClientRequest, Connector};

/// On-demand relays kept at once; the least recently used is dropped.
const MAX_ON_DEMAND: usize = 16;
const ON_DEMAND_IDLE: Duration = Duration::from_secs(600);

/// A parsed relay address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayTarget {
    /// `relay+ws`, `relay+wss`, or `relay+quic`.
    pub scheme: String,
    pub authority: String,
    pub relay: Option<PeerId>,
    pub peer: PeerId,
}

impl RelayTarget {
    pub fn parse(addr: &Address) -> Result<Self> {
        let scheme = addr.scheme();
        if scheme != "relay+ws" && scheme != "relay+wss" && scheme != "relay+quic" {
            return Err(Error::Unsupported(format!("not a relay address: {addr}")));
        }
        let (authority, path) = addr
            .rest()
            .split_once('/')
            .ok_or_else(|| Error::malformed(format!("missing peer id in relay address {addr}")))?;
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let (relay, peer) = match segs.as_slice() {
            [peer] => (None, PeerId::from_str(peer)?),
            [relay, peer] => (Some(PeerId::from_str(relay)?), PeerId::from_str(peer)?),
            _ => return Err(Error::malformed(format!("bad relay address {addr}"))),
        };
        if authority.is_empty() {
            return Err(Error::malformed(format!(
                "missing host in relay address {addr}"
            )));
        }
        Ok(Self {
            scheme: scheme.to_string(),
            authority: authority.to_string(),
            relay,
            peer,
        })
    }

    pub fn key(&self) -> String {
        format!("{}://{}", self.scheme, self.authority)
    }

    pub fn ws_url(&self) -> String {
        match self.scheme.as_str() {
            "relay+wss" => format!("wss://{}/v2/ws", self.authority),
            "relay+quic" => format!("quic://{}", self.authority),
            _ => format!("ws://{}/v2/ws", self.authority),
        }
    }

    pub fn to_address(&self) -> Address {
        Address::new(match self.relay {
            Some(r) => format!("{}://{}/{}/{}", self.scheme, self.authority, r, self.peer),
            None => format!("{}://{}/{}", self.scheme, self.authority, self.peer),
        })
        .expect("relay address with a parsed authority is valid")
    }
}

#[derive(Clone, Default)]
struct RelayHealth {
    ewma_rtt_ms: Option<f64>,
    consecutive_failures: u32,
    quarantined_until: Option<Instant>,
    last_success: Option<Instant>,
    starred: bool,
}

impl RelayHealth {
    fn is_quarantined(&self, now: Instant) -> bool {
        self.quarantined_until.is_some_and(|until| until > now)
    }

    fn priority_for(&self, scheme: &str, known_disconnected: bool, now: Instant) -> i32 {
        if self.is_quarantined(now) {
            return -10_000;
        }
        let starred_bonus = if self.starred { 500 } else { 0 };
        let quic_bonus = if scheme == "relay+quic" { 200 } else { 0 };
        let rtt_penalty = self.ewma_rtt_ms.unwrap_or(100.0).clamp(0.0, 2000.0) as i32;
        let fail_penalty = (self.consecutive_failures.min(40) as i32) * 250;
        let disconn_penalty = if known_disconnected { 300 } else { 0 };
        1000 + starred_bonus + quic_bonus - rtt_penalty - fail_penalty - disconn_penalty
    }

    fn record_outcome(&mut self, ok: bool, rtt: Option<Duration>, now: Instant) {
        if ok {
            self.consecutive_failures = 0;
            self.quarantined_until = None;
            self.last_success = Some(now);
            if let Some(d) = rtt {
                let sample = d.as_secs_f64() * 1000.0;
                self.ewma_rtt_ms = Some(match self.ewma_rtt_ms {
                    Some(prev) => 0.3 * sample + 0.7 * prev,
                    None => sample,
                });
            }
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
            if self.consecutive_failures >= 2 {
                let shift = (self.consecutive_failures - 2).min(6);
                let secs = (5u64 << shift).min(300);
                self.quarantined_until = Some(now + Duration::from_secs(secs));
            }
        }
    }
}

/// Public snapshot of a relay's health score and state.
#[derive(Clone, Debug, Serialize)]
pub struct RelayHealthSnapshot {
    pub key: String,
    pub url: String,
    pub connected: bool,
    pub ewma_rtt_ms: Option<u32>,
    pub consecutive_failures: u32,
    pub quarantined: bool,
    pub starred: bool,
    pub priority: i32,
}

struct Entry {
    client: RendezvousClient,
    home: bool,
    listening: bool,
    pinned: Option<PeerId>,
    last_used: Instant,
}

struct Inner {
    identity: Identity,
    template: ClientConfig,
    passes: Mutex<Vec<SignedRelayPass>>,
    clients: Mutex<HashMap<String, Entry>>,
    health: Mutex<HashMap<String, RelayHealth>>,
    inbound_tx: mpsc::Sender<Link>,
    inbound_rx: Mutex<Option<mpsc::Receiver<Link>>>,
}

/// Relay transport over any number of relays. Cheap to clone.
#[derive(Clone)]
pub struct RelayPool {
    inner: Arc<Inner>,
}

impl RelayPool {
    /// `template` supplies timeouts and TLS for every client; its URL is
    /// ignored.
    pub fn new(identity: Identity, template: ClientConfig) -> Self {
        let (inbound_tx, inbound_rx) = mpsc::channel(64);
        Self {
            inner: Arc::new(Inner {
                identity,
                passes: Mutex::new(template.passes.clone()),
                template,
                clients: Mutex::new(HashMap::new()),
                health: Mutex::new(HashMap::new()),
                inbound_tx,
                inbound_rx: Mutex::new(Some(inbound_rx)),
            }),
        }
    }

    fn config_for(&self, url: &str, pinned: Option<PeerId>) -> ClientConfig {
        let mut c = self.inner.template.clone();
        c.url = url.to_string();
        c.expected_server = pinned;
        c.passes = self.inner.passes.lock().unwrap().clone();
        c
    }

    /// Stay connected to the relay at `url`, accept links through it, and
    /// return its client. `pinned` is the relay's key, if known.
    pub fn add_home(&self, url: &str, pinned: Option<PeerId>) -> Result<RendezvousClient> {
        self.add(url, pinned, true)
    }

    /// Stay connected to `url` for discovery, signalling or the mailbox, but
    /// accept no relayed links through it. It is still used for dialling.
    pub fn add_quiet(&self, url: &str, pinned: Option<PeerId>) -> Result<RendezvousClient> {
        self.add(url, pinned, false)
    }

    fn add(&self, url: &str, pinned: Option<PeerId>, listening: bool) -> Result<RendezvousClient> {
        let client =
            RendezvousClient::start(self.config_for(url, pinned), self.inner.identity.clone())?;
        let key = target_key(&client);
        let old = self.inner.clients.lock().unwrap().insert(
            key.clone(),
            Entry {
                client: client.clone(),
                home: true,
                listening,
                pinned,
                last_used: Instant::now(),
            },
        );
        self.inner.health.lock().unwrap().entry(key).or_default();
        if let Some(old) = old {
            old.client.shutdown();
        }
        if !listening {
            return Ok(client);
        }
        self.accept_from(&client);
        Ok(client)
    }

    fn accept_from(&self, client: &RendezvousClient) {
        let (c, tx) = (client.clone(), self.inner.inbound_tx.clone());
        tokio::spawn(async move {
            let Ok(mut l) = c.listen().await else { return };
            while let Ok(link) = l.accept().await {
                if tx.send(link).await.is_err() {
                    break;
                }
            }
        });
    }

    /// Stop using the relay at `url`.
    pub fn remove(&self, url: &str) -> bool {
        let Ok(key) = url_key(url) else { return false };
        match self.inner.clients.lock().unwrap().remove(&key) {
            Some(e) => {
                e.client.shutdown();
                true
            }
            None => false,
        }
    }

    /// Our address through a home relay (with its key when pinned).
    pub fn address_via(&self, client: &RendezvousClient) -> Address {
        let pinned = self
            .inner
            .clients
            .lock()
            .unwrap()
            .get(&target_key(client))
            .and_then(|e| e.pinned);
        match pinned {
            Some(relay) => {
                let base = client.relay_address();
                let mut t = RelayTarget::parse(&base).expect("own relay address parses");
                t.relay = Some(relay);
                t.to_address()
            }
            None => client.relay_address(),
        }
    }

    /// Mark or unmark a relay as starred (preferred).
    pub fn set_starred(&self, url: &str, starred: bool) -> Result<()> {
        let key = health_key(url)?;
        let mut h = self.inner.health.lock().unwrap();
        h.entry(key).or_default().starred = starred;
        Ok(())
    }

    /// Snapshot of tracked relay health scores sorted best-first.
    pub fn health_snapshot(&self) -> Vec<RelayHealthSnapshot> {
        let now = Instant::now();
        let client_info: HashMap<String, (String, bool)> = {
            let map = self.inner.clients.lock().unwrap();
            map.iter()
                .map(|(k, e)| {
                    (
                        k.clone(),
                        (e.client.url().to_string(), e.client.is_connected()),
                    )
                })
                .collect()
        };
        let health = self.inner.health.lock().unwrap();
        let mut out = Vec::new();
        for (key, (url, connected)) in &client_info {
            let h = health.get(key).cloned().unwrap_or_default();
            let scheme = key.split_once("://").map(|(s, _)| s).unwrap_or("relay+ws");
            out.push(RelayHealthSnapshot {
                key: key.clone(),
                url: url.clone(),
                connected: *connected,
                ewma_rtt_ms: h
                    .ewma_rtt_ms
                    .map(|v| v.round().clamp(0.0, u32::MAX as f64) as u32),
                consecutive_failures: h.consecutive_failures,
                quarantined: h.is_quarantined(now),
                starred: h.starred,
                priority: h.priority_for(scheme, !*connected, now),
            });
        }
        for (key, h) in health.iter() {
            if client_info.contains_key(key) {
                continue;
            }
            let scheme = key.split_once("://").map(|(s, _)| s).unwrap_or("relay+ws");
            out.push(RelayHealthSnapshot {
                key: key.clone(),
                url: key.clone(),
                connected: false,
                ewma_rtt_ms: h
                    .ewma_rtt_ms
                    .map(|v| v.round().clamp(0.0, u32::MAX as f64) as u32),
                consecutive_failures: h.consecutive_failures,
                quarantined: h.is_quarantined(now),
                starred: h.starred,
                priority: h.priority_for(scheme, false, now),
            });
        }
        out.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.key.cmp(&b.key)));
        out
    }

    pub fn home_clients(&self) -> Vec<RendezvousClient> {
        self.inner
            .clients
            .lock()
            .unwrap()
            .values()
            .filter(|e| e.home)
            .map(|e| e.client.clone())
            .collect()
    }

    /// Replace the passes presented to every relay, now and on reconnect.
    pub async fn set_passes(&self, passes: Vec<SignedRelayPass>) {
        *self.inner.passes.lock().unwrap() = passes.clone();
        let clients: Vec<_> = self
            .inner
            .clients
            .lock()
            .unwrap()
            .values()
            .map(|e| e.client.clone())
            .collect();
        for c in clients {
            if let Err(e) = c.set_passes(passes.clone()).await {
                tracing::debug!(url = c.url(), "presenting relay passes failed: {e}");
            }
        }
    }

    fn client_for(&self, t: &RelayTarget) -> Result<RendezvousClient> {
        let mut map = self.inner.clients.lock().unwrap();
        if let Some(e) = map.get_mut(&t.key()) {
            if let (Some(want), Some(have)) = (t.relay, e.client.server_peer_id()) {
                if want != have {
                    return Err(Error::Auth(format!(
                        "relay at {} is {have}, not {want}",
                        t.authority
                    )));
                }
            }
            e.last_used = Instant::now();
            return Ok(e.client.clone());
        }
        // Drop idle on-demand relays, then the least recently used one if full.
        let now = Instant::now();
        map.retain(|_, e| {
            let keep = e.home || now.duration_since(e.last_used) < ON_DEMAND_IDLE;
            if !keep {
                e.client.shutdown();
            }
            keep
        });
        if map.values().filter(|e| !e.home).count() >= MAX_ON_DEMAND {
            if let Some(k) = map
                .iter()
                .filter(|(_, e)| !e.home)
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
            {
                if let Some(e) = map.remove(&k) {
                    e.client.shutdown();
                }
            }
        }
        let client = RendezvousClient::start(
            self.config_for(&t.ws_url(), t.relay),
            self.inner.identity.clone(),
        )?;
        self.inner
            .health
            .lock()
            .unwrap()
            .entry(t.key())
            .or_default();
        map.insert(
            t.key(),
            Entry {
                client: client.clone(),
                home: false,
                listening: false,
                pinned: t.relay,
                last_used: now,
            },
        );
        Ok(client)
    }
}

fn health_key(url_or_key: &str) -> Result<String> {
    if url_or_key.starts_with("relay+") {
        if let Ok(a) = Address::new(url_or_key) {
            if let Ok(t) = RelayTarget::parse(&a) {
                return Ok(t.key());
            }
        }
        let (scheme, rest) = url_or_key
            .split_once("://")
            .ok_or_else(|| Error::malformed("bad relay key"))?;
        let auth = rest.split('/').next().unwrap_or("");
        if !auth.is_empty() {
            return Ok(format!("{scheme}://{auth}"));
        }
    }
    url_key(url_or_key)
}

/// Read a relay's challenge without authenticating: its key and limits
/// (access mode, trusted pass issuers, rates).
pub async fn describe_relay(ws_url: &str, timeout: Duration) -> Result<(PeerId, Limits)> {
    describe_relay_pinned(ws_url, None, timeout).await
}

/// Read a relay's challenge without authenticating, optionally pinning an
/// expected server [`PeerId`] and checking self-signed Ed25519 TLS certs
/// against the challenge identity.
pub async fn describe_relay_pinned(
    url: &str,
    expected: Option<PeerId>,
    timeout: Duration,
) -> Result<(PeerId, Limits)> {
    let parsed = url::Url::parse(url).map_err(|e| Error::malformed(e.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::malformed("relay URL without host"))?
        .to_string();
    let authority = match parsed.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };

    let fut = async move {
        let captured_spki: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
        let first = match parsed.scheme() {
            "quic" => {
                let mut res =
                    connect_quic(&parsed, &authority, expected, None, timeout, None).await?;
                let first = res.stream.next().await.ok_or(Error::Closed)?;
                *captured_spki.lock().unwrap() = *res.captured_spki.lock().unwrap();
                first.map_err(|e| Error::Io(std::io::Error::other(e)))?
            }
            "wss" => {
                let req = url
                    .into_client_request()
                    .map_err(|e| Error::malformed(format!("invalid relay URL: {e}")))?;
                let tls = client_tls_config(expected, Some(captured_spki.clone()), None)?;
                let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(
                    req,
                    None,
                    false,
                    Some(Connector::Rustls(tls)),
                )
                .await
                .map_err(|e| {
                    Error::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        e,
                    ))
                })?;
                let mut adapter = TungsteniteHubAdapter(ws);
                adapter
                    .next()
                    .await
                    .ok_or(Error::Closed)?
                    .map_err(|e| Error::Io(std::io::Error::other(e)))?
            }
            "ws" => {
                let (mut ws, _) = tokio_tungstenite::connect_async(url).await.map_err(|e| {
                    Error::Io(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        e,
                    ))
                })?;
                let msg = ws
                    .next()
                    .await
                    .ok_or(Error::Closed)?
                    .map_err(|e| Error::Io(std::io::Error::other(e)))?;
                let _ = ws.close(None).await;
                let text = msg
                    .into_text()
                    .map_err(|_| Error::Protocol("expected a text challenge".into()))?;
                HubFrame::Text(text.to_string())
            }
            other => {
                return Err(Error::malformed(format!(
                    "relay URL scheme must be ws, wss, or quic, not {other}"
                )));
            }
        };

        let text = match first {
            HubFrame::Text(t) => t,
            HubFrame::Binary(_) => return Err(Error::Protocol("expected a text challenge".into())),
        };
        match ServerMsg::decode_json(&text, MAX_TEXT_FRAME_BYTES)
            .map_err(|e| Error::Protocol(e.to_string()))?
        {
            ServerMsg::Challenge { server, limits, .. } => {
                if let Some(exp) = expected {
                    if server != exp {
                        return Err(Error::Auth(format!(
                            "relay identity {server} does not match expected {exp}"
                        )));
                    }
                }
                if let Some(pk) = *captured_spki.lock().unwrap() {
                    if pk != server.0 {
                        return Err(Error::Auth(format!(
                            "relay TLS key does not match challenge identity {server}"
                        )));
                    }
                }
                Ok((server, limits))
            }
            ServerMsg::Error { code, message, .. } => {
                Err(Error::Protocol(format!("{code}: {message}")))
            }
            _ => Err(Error::Protocol("expected a challenge".into())),
        }
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| Error::Timeout)?
}

fn target_key(c: &RendezvousClient) -> String {
    RelayTarget::parse(&c.relay_address())
        .map(|t| t.key())
        .unwrap_or_default()
}

fn url_key(url: &str) -> Result<String> {
    let u = url::Url::parse(url).map_err(|e| Error::malformed(e.to_string()))?;
    let scheme = match u.scheme() {
        "ws" => "relay+ws",
        "wss" => "relay+wss",
        "quic" => "relay+quic",
        s => {
            return Err(Error::malformed(format!(
                "relay URL scheme must be ws, wss, or quic, not {s}"
            )))
        }
    };
    let host = u
        .host_str()
        .ok_or_else(|| Error::malformed("relay URL without host"))?;
    Ok(match u.port() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

#[async_trait]
impl Transport for RelayPool {
    fn name(&self) -> &'static str {
        "relay-ws"
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["relay+ws", "relay+wss", "relay+quic"]
    }

    async fn dial(&self, addr: &Address) -> Result<Link> {
        let t = RelayTarget::parse(addr)?;
        let client = self.client_for(&t)?;
        // The client only understands `<authority>/<peer>`.
        let plain = RelayTarget { relay: None, ..t };
        client.dial(&plain.to_address()).await
    }

    async fn dial_from(&self, addr: &Address, from: &Interface) -> Result<Link> {
        let t = RelayTarget::parse(addr)?;
        let mut config = self.config_for(&t.ws_url(), t.relay);
        config.interface = Some(from.clone());
        let identity = self.inner.identity.clone();
        let client = RendezvousClient::connect_with_config(config, identity).await?;
        // A relay hands new links to the device's latest connection.
        let is_listening = {
            let clients = self.inner.clients.lock().unwrap();
            clients.get(&t.key()).is_some_and(|e| e.listening)
        };
        if is_listening {
            self.accept_from(&client);
        }
        let plain = RelayTarget { relay: None, ..t };
        let link = client.dial(&plain.to_address()).await;
        if link.is_err() {
            client.shutdown();
        }
        link
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let rx = self
            .inner
            .inbound_rx
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| Error::Unsupported("relay pool is already listening".into()))?;
        Ok(Box::new(PoolListener {
            rx,
            pool: self.clone(),
        }))
    }

    fn address_priority(&self, addr: &Address) -> i32 {
        let Ok(t) = RelayTarget::parse(addr) else {
            return 0;
        };
        let key = t.key();
        let known_disconnected = self
            .inner
            .clients
            .lock()
            .unwrap()
            .get(&key)
            .is_some_and(|e| !e.client.is_connected());
        let now = Instant::now();
        let health = self.inner.health.lock().unwrap();
        let h = health.get(&key).cloned().unwrap_or_default();
        h.priority_for(&t.scheme, known_disconnected, now)
    }

    fn note_dial_outcome(&self, addr: &Address, ok: bool, rtt: Option<Duration>) {
        let Ok(t) = RelayTarget::parse(addr) else {
            return;
        };
        let mut health = self.inner.health.lock().unwrap();
        health
            .entry(t.key())
            .or_default()
            .record_outcome(ok, rtt, Instant::now());
    }
}

struct PoolListener {
    rx: mpsc::Receiver<Link>,
    pool: RelayPool,
}

#[async_trait]
impl Listener for PoolListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }

    fn addresses(&self) -> Vec<Address> {
        let clients: Vec<_> = self
            .pool
            .inner
            .clients
            .lock()
            .unwrap()
            .values()
            .filter(|e| e.listening)
            .map(|e| e.client.clone())
            .collect();
        clients.iter().map(|c| self.pool.address_via(c)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_and_pinned_addresses() {
        let peer = Identity::generate().peer_id();
        let relay = Identity::generate().peer_id();
        let a = Address::new(format!("relay+wss://fs.example:443/{peer}")).unwrap();
        let t = RelayTarget::parse(&a).unwrap();
        assert_eq!(
            (t.authority.as_str(), t.relay, t.peer),
            ("fs.example:443", None, peer)
        );
        assert_eq!(t.ws_url(), "wss://fs.example:443/v2/ws");
        assert_eq!(t.to_address(), a);

        let b = Address::new(format!("relay+ws://203.0.113.5:7480/{relay}/{peer}")).unwrap();
        let t = RelayTarget::parse(&b).unwrap();
        assert_eq!((t.relay, t.peer), (Some(relay), peer));
        assert_eq!(t.key(), "relay+ws://203.0.113.5:7480");
        assert_eq!(t.to_address(), b);

        assert!(RelayTarget::parse(&Address::new("relay+ws://host/").unwrap()).is_err());
        assert!(RelayTarget::parse(&Address::new(format!("tcp://host/{peer}")).unwrap()).is_err());
        assert!(
            RelayTarget::parse(&Address::new(format!("relay+ws://h/a/b/{peer}")).unwrap()).is_err()
        );
        assert_eq!(
            url_key("wss://fs.example/v2/ws").unwrap(),
            "relay+wss://fs.example"
        );

        let q = Address::new(format!("relay+quic://fs.example:4433/{relay}/{peer}")).unwrap();
        let qt = RelayTarget::parse(&q).unwrap();
        assert_eq!(
            (qt.scheme.as_str(), qt.relay, qt.peer),
            ("relay+quic", Some(relay), peer)
        );
        assert_eq!(qt.ws_url(), "quic://fs.example:4433");
        assert_eq!(
            url_key("quic://fs.example:4433").unwrap(),
            "relay+quic://fs.example:4433"
        );
    }

    #[test]
    fn health_scoring_quarantine_and_starring() {
        let id = Identity::generate();
        let peer = Identity::generate().peer_id();
        let pool = RelayPool::new(id, ClientConfig::new("ws://127.0.0.1:1/v2/ws"));
        let addr_ws = Address::new(format!("relay+wss://a.example/{peer}")).unwrap();
        let addr_quic = Address::new(format!("relay+quic://b.example:4433/{peer}")).unwrap();

        assert!(pool.address_priority(&addr_quic) > pool.address_priority(&addr_ws));
        pool.note_dial_outcome(&addr_ws, true, Some(Duration::from_millis(20)));
        pool.set_starred("wss://a.example/v2/ws", true).unwrap();
        assert!(pool.address_priority(&addr_ws) > pool.address_priority(&addr_quic));

        pool.note_dial_outcome(&addr_ws, false, None);
        assert!(pool.address_priority(&addr_ws) > 0);
        pool.note_dial_outcome(&addr_ws, false, None);
        assert_eq!(pool.address_priority(&addr_ws), -10_000);

        pool.note_dial_outcome(&addr_ws, true, Some(Duration::from_millis(15)));
        assert!(pool.address_priority(&addr_ws) > 1000);
    }
}
