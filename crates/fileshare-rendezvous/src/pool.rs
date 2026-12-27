//! One relay transport for many relays.
//!
//! [`RelayPool`] owns a [`RendezvousClient`] per relay and routes each
//! `relay+ws(s)|quic://host[:port]/[<relay id>/]<peer id>` address to the client
//! for that host. *Home* relays are ones we stay connected to and advertise
//! (our rendezvous servers and any peer relays we use). Relays named only in
//! someone else's address are connected on demand and dropped when idle
//! ([`crate::book`]).
//!
//! An address may carry the relay's key before the peer id. The pool then
//! refuses a relay that answers with another key, so a peer relay found on a
//! public DHT cannot be impersonated at its address.

use crate::{
    book::{Book, Conn, Entry, Use, IDLE},
    client::{ClientConfig, RendezvousClient},
    open::{open, To},
    pass::SignedRelayPass,
    proto::{HubFrame, Limits, ServerMsg, MAX_TEXT_FRAME_BYTES},
};
use async_trait::async_trait;
use fileshare_core::{
    id::PeerId,
    interface::Interface,
    transport::{Address, Link, Listener, Transport},
    Error, Identity, Result,
};
use futures::{SinkExt, StreamExt};
use serde::Serialize;
use std::{
    collections::HashMap,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

/// How long a relay may take to connect us, and then to connect us to someone:
/// less than the engine waits for both, so that it's known which didn't.
const CONNECT: Duration = Duration::from_secs(3);
const REACH: Duration = Duration::from_secs(6);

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
        url_of(&self.key())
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

impl Conn for RendezvousClient {
    fn key(&self) -> Option<PeerId> {
        self.server_peer_id()
    }
    fn is_up(&self) -> bool {
        self.is_connected()
    }
    fn is_busy(&self) -> bool {
        RendezvousClient::is_busy(self)
    }
    fn is(&self, other: &Self) -> bool {
        self.is_same(other)
    }
    fn end(&self) {
        self.shutdown();
    }
}

struct Inner {
    identity: Identity,
    template: ClientConfig,
    passes: Mutex<Vec<SignedRelayPass>>,
    clients: Mutex<Book<RendezvousClient>>,
    /// Whether something looks after the connections that are only kept while
    /// they're used.
    sweeping: AtomicBool,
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
                clients: Mutex::default(),
                sweeping: AtomicBool::new(false),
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
        self.take(url, pinned, Use::Home)
    }

    /// Stay connected to `url` for discovery, signalling or the mailbox, but
    /// accept no relayed links through it. It is still used for dialling.
    pub fn add_quiet(&self, url: &str, pinned: Option<PeerId>) -> Result<RendezvousClient> {
        self.take(url, pinned, Use::Quiet)
    }

    fn take(&self, url: &str, wanted: Option<PeerId>, what: Use) -> Result<RendezvousClient> {
        let key = url_key(url)?;
        let open = || {
            let config = self.config_for(url, wanted);
            RendezvousClient::start(config, self.inner.identity.clone())
        };
        let mut book = self.inner.clients.lock().unwrap();
        let (client, accept) = book.take(&key, wanted, what, Instant::now(), open)?;
        drop(book);
        self.inner.health.lock().unwrap().entry(key).or_default();
        if let Some(accept) = accept {
            self.accept_from(&client, accept);
        }
        if what == Use::Dial {
            self.sweep();
        }
        Ok(client)
    }

    /// End what's no longer used, for as long as there's anything to look
    /// after.
    fn sweep(&self) {
        if self.inner.sweeping.swap(true, Ordering::AcqRel) {
            return;
        }
        let pool = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(IDLE / 10).await;
                let Some(pool) = pool.upgrade() else { return };
                let mut book = pool.clients.lock().unwrap();
                let more = book.sweep(Instant::now());
                // Anyone can name any number of relays.
                let used = |host: &String| book.all().iter().any(|e| e.host == *host);
                let mut health = pool.health.lock().unwrap();
                health.retain(|host, h| h.starred || used(host));
                if !more {
                    pool.sweeping.store(false, Ordering::Release);
                    return;
                }
            }
        });
    }

    /// Leave all relays for good.
    pub fn shutdown(&self) {
        self.all_clients()
            .iter()
            .for_each(RendezvousClient::shutdown);
    }

    fn accept_from(&self, client: &RendezvousClient, wanted: Arc<AtomicBool>) {
        let (client, tx) = (client.clone(), self.inner.inbound_tx.clone());
        tokio::spawn(async move {
            let Ok(mut l) = client.listen().await else {
                return;
            };
            // It ends when nobody uses it any more.
            drop(client);
            while let Ok(link) = l.accept().await {
                if !wanted.load(Ordering::Relaxed) {
                    continue;
                }
                if tx.send(link).await.is_err() {
                    break;
                }
            }
        });
    }

    /// Stop staying connected to the relay at `url`, unless it's wanted for
    /// something else too. Whether it isn't.
    pub fn remove(&self, url: &str, pinned: Option<PeerId>) -> bool {
        let Ok(key) = url_key(url) else { return false };
        let mut book = self.inner.clients.lock().unwrap();
        let gone = book.leave(&key, pinned, Instant::now());
        drop(book);
        if gone {
            self.sweep();
        }
        gone
    }

    /// Whether we're connected to this relay to stay, by its address or its
    /// key.
    pub fn has_home(&self, url: &str, key: Option<PeerId>) -> bool {
        let host = url_key(url).unwrap_or_default();
        let book = self.inner.clients.lock().unwrap();
        book.all().iter().filter(|e| e.is_home()).any(|e| {
            let known = e.pinned.or(e.conn.key());
            e.host == host || (key.is_some() && known == key)
        })
    }

    /// Whether others are to reach us through the relay at `url`.
    pub fn is_for_others(&self, url: &str) -> bool {
        let host = url_key(url).unwrap_or_default();
        let book = self.inner.clients.lock().unwrap();
        let mut at = book.all().iter().filter(|e| e.host == host);
        at.any(Entry::is_for_others)
    }

    /// Our address through a home relay (with its key when pinned).
    pub fn address_via(&self, client: &RendezvousClient) -> Address {
        let book = self.inner.clients.lock().unwrap();
        let entry = book.all().iter().find(|e| e.conn.is_same(client));
        let mut own =
            RelayTarget::parse(&client.relay_address()).expect("own relay address parses");
        own.relay = entry.and_then(|e| e.pinned);
        own.to_address()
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
            let book = self.inner.clients.lock().unwrap();
            let info = |e: &Entry<RendezvousClient>| {
                let state = (e.conn.url().to_string(), e.conn.is_connected());
                (e.host.clone(), state)
            };
            book.all().iter().map(info).collect()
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
        let book = self.inner.clients.lock().unwrap();
        let homes = book.all().iter().filter(|e| e.is_home());
        homes.map(|e| e.conn.clone()).collect()
    }

    fn all_clients(&self) -> Vec<RendezvousClient> {
        let book = self.inner.clients.lock().unwrap();
        book.all().iter().map(|e| e.conn.clone()).collect()
    }

    /// Replace the passes presented to every relay, now and on reconnect.
    pub async fn set_passes(&self, passes: Vec<SignedRelayPass>) {
        *self.inner.passes.lock().unwrap() = passes.clone();
        let clients = self.all_clients();
        for c in clients {
            if let Err(e) = c.set_passes(passes.clone()).await {
                tracing::debug!(url = c.url(), "presenting relay passes failed: {e}");
            }
        }
    }

    /// Whether a relay did what it's there for.
    fn note(&self, key: &str, ok: bool, rtt: Option<Duration>) {
        let mut health = self.inner.health.lock().unwrap();
        let health = health.entry(key.to_string()).or_default();
        health.record_outcome(ok, rtt, Instant::now());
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

    let scheme = parsed.scheme();
    if !matches!(scheme, "ws" | "wss" | "quic") {
        return Err(Error::malformed(format!(
            "relay URL scheme must be ws, wss, or quic, not {scheme}"
        )));
    }

    let fut = async move {
        let mut opened = open(To {
            url: &parsed,
            authority: &authority,
            expected,
            any_key: true,
            timeout,
            from: None,
        })
        .await?;
        let first = opened.stream.next().await.ok_or(Error::Closed)?;
        let first = first.map_err(|e| Error::Io(std::io::Error::other(e)))?;
        let _ = opened.stream.close().await;

        let text = match first {
            HubFrame::Text(t) => t,
            _ => return Err(Error::Protocol("expected a text challenge".into())),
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
                if let Some(key) = opened.key {
                    if key != server.0 {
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

/// Where the relay is that `url` leads to, and nothing else that's in it.
pub fn only_host(url: &str) -> Result<String> {
    Ok(url_of(&url_key(url)?))
}

fn url_of(key: &str) -> String {
    let there = key.trim_start_matches("relay+");
    match there.starts_with("quic") {
        true => there.into(),
        false => format!("{there}/v2/ws"),
    }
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
        let key = t.key();
        let client = self.take(&t.ws_url(), t.relay, Use::Dial)?;
        if let Err(e) = client.connected(CONNECT).await {
            self.note(&key, false, None);
            return Err(e);
        }
        if let (Some(want), Some(have)) = (t.relay, client.server_peer_id()) {
            if want != have {
                let what = format!("relay at {} is {have}, not {want}", t.authority);
                return Err(Error::Auth(what));
            }
        }
        // The client only understands `<authority>/<peer>`.
        let plain = RelayTarget { relay: None, ..t };
        let asked = Instant::now();
        let link = tokio::time::timeout(REACH, client.dial(&plain.to_address())).await;
        let link = link.map_err(|_| Error::Timeout).flatten();
        match &link {
            Ok(_) => {
                self.note(&key, true, Some(asked.elapsed()));
                let mut book = self.inner.clients.lock().unwrap();
                book.used(&client, Instant::now());
            }
            // It says that they aren't there: it works.
            Err(Error::NotFound(_)) => self.note(&key, true, None),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                self.note(&key, true, None);
            }
            Err(_) => self.note(&key, false, None),
        }
        link
    }

    async fn dial_from(&self, addr: &Address, from: &Interface) -> Result<Link> {
        let t = RelayTarget::parse(addr)?;
        let mut config = self.config_for(&t.ws_url(), t.relay);
        config.interface = Some(from.clone());
        let identity = self.inner.identity.clone();
        let client = RendezvousClient::connect_with_config(config, identity).await?;
        // A relay hands new links to the device's latest connection.
        let wanted = {
            let book = self.inner.clients.lock().unwrap();
            let there = book.all().iter().find(|e| e.host == t.key());
            there.map(|e| e.accepting.clone())
        };
        self.accept_from(&client, wanted.unwrap_or_else(|| Arc::new(true.into())));
        let plain = RelayTarget { relay: None, ..t };
        // From now on only what goes over it keeps it.
        client.dial(&plain.to_address()).await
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
        let known_disconnected = {
            let book = self.inner.clients.lock().unwrap();
            let mut there = book.all().iter().filter(|e| e.host == key).peekable();
            there.peek().is_some() && !there.any(|e| e.conn.is_connected())
        };
        let now = Instant::now();
        let health = self.inner.health.lock().unwrap();
        let h = health.get(&key).cloned().unwrap_or_default();
        h.priority_for(&t.scheme, known_disconnected, now)
    }

    fn network_changed(&self) {
        for client in self.all_clients() {
            client.check();
        }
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
        let clients: Vec<_> = {
            let book = self.pool.inner.clients.lock().unwrap();
            let homes = book.all().iter().filter(|e| e.is_for_others());
            homes.map(|e| e.conn.clone()).collect()
        };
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

        let ws = "relay+wss://a.example";
        assert!(pool.address_priority(&addr_quic) > pool.address_priority(&addr_ws));
        pool.note(ws, true, Some(Duration::from_millis(20)));
        pool.set_starred("wss://a.example/v2/ws", true).unwrap();
        assert!(pool.address_priority(&addr_ws) > pool.address_priority(&addr_quic));

        pool.note(ws, false, None);
        assert!(pool.address_priority(&addr_ws) > 0);
        pool.note(ws, false, None);
        assert_eq!(pool.address_priority(&addr_ws), -10_000);

        pool.note(ws, true, Some(Duration::from_millis(15)));
        assert!(pool.address_priority(&addr_ws) > 1000);
    }
}
