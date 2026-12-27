//! Client for the v2 rendezvous, signalling, relay and mailbox protocol.
//!
//! [`RendezvousClient`] connects to `ws(s)://host/v2/ws`, authenticates with
//! the node's Ed25519 [`Identity`], automatically reconnects with exponential
//! backoff, and implements both [`fileshare_core::discovery::Discovery`] and
//! [`fileshare_core::transport::Transport`].

use crate::open::{open, BoxHubStream, Opened, To};
use crate::pass::{SignedRelayPass, MAX_PASSES_PER_AUTH};
use crate::proto::{
    auth_signing_input, decode_relay_frame, encode_relay_frame, key_login_signing_input, B64Bytes,
    ClientMsg, HubFrame, Limits, MailboxEntry, Piece, RelayUsage, ServerMsg, TurnCredential,
    LOGIN_BY_KEY, MAIL_PIECE, MAX_RELAY_PAYLOAD_BYTES, MAX_TEXT_FRAME_BYTES, SLOWEST,
};
use async_trait::async_trait;
use bytes::{Buf, Bytes};
use fileshare_core::{
    discovery::{Discovery, SignedPeerRecord, CLOCK_SLACK_SECS},
    id::PeerId,
    interface::Interface,
    retry::Backoff,
    store::now_secs,
    transport::{Address, Link, LinkInfo, Listener, Transport},
    Error, Identity, Result,
};
use futures::{channel::mpsc as fmpsc, Sink, SinkExt, Stream, StreamExt};
use std::{
    collections::HashMap,
    pin::Pin,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, Weak,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{broadcast, mpsc, oneshot, watch, Notify};
use tokio::time::Instant;
use url::Url;

fn ensure_crypto_provider() {
    #[cfg(not(target_os = "wasi"))]
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

const DEFAULT_OUTBOUND_QUEUE: usize = 256;
const DEFAULT_CHANNEL_OUT_FRAMES: usize = 32;
const DEFAULT_CHANNEL_IN_FRAMES: usize = 128;
const DEFAULT_INBOUND_LINKS_CAP: usize = 64;
const SIGNAL_BROADCAST_CAP: usize = 256;
const RELAY_WRITE_CHUNK: usize = 32 * 1024;
/// How long a channel may take nothing before it counts as dead.
const STALL: Duration = Duration::from_secs(20);
/// How long what was still to be sent may take once the client ends.
const LAST_WORDS: Duration = Duration::from_secs(1);

/// Configuration for [`RendezvousClient`].
#[derive(Clone)]
pub struct ClientConfig {
    pub url: String,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub reconnect_base: Duration,
    pub reconnect_max: Duration,
    /// Relay passes to present when the server trusts their issuer.
    pub passes: Vec<SignedRelayPass>,
    /// Refuse the server unless its challenge carries this identity. Used for
    /// peer relays, whose addresses name the relay's key.
    pub expected_server: Option<PeerId>,
    /// Connect over this interface.
    pub interface: Option<Interface>,
}

impl ClientConfig {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(15),
            reconnect_base: Duration::from_millis(250),
            reconnect_max: Duration::from_secs(30),
            passes: Vec::new(),
            expected_server: None,
            interface: None,
        }
    }
}

/// Decoded item fetched from a peer's mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxItemData {
    pub mid: String,
    pub from: PeerId,
    pub blob: Vec<u8>,
}

/// Stream of incoming signalling messages `(from, json)` from [`RendezvousClient::signals`].
pub struct SignalStream {
    rx: broadcast::Receiver<(PeerId, serde_json::Value)>,
}

impl SignalStream {
    pub async fn recv(&mut self) -> Option<(PeerId, serde_json::Value)> {
        loop {
            match self.rx.recv().await {
                Ok(item) => return Some(item),
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

impl Stream for SignalStream {
    type Item = (PeerId, serde_json::Value);

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let fut = self.rx.recv();
            tokio::pin!(fut);
            match fut.poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(item)) => return Poll::Ready(Some(item)),
                Poll::Ready(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                Poll::Ready(Err(broadcast::error::RecvError::Closed)) => return Poll::Ready(None),
            }
        }
    }
}

use std::future::Future;

#[derive(Clone, Debug, PartialEq, Eq)]
enum ConnState {
    Disconnected,
    Connected(u64),
}

struct SessionSenders {
    ctl_tx: mpsc::Sender<HubFrame>,
    data_tx: mpsc::Sender<HubFrame>,
    /// How much the server said, and to end the session if it no longer does.
    heard: Arc<AtomicU64>,
    gone: Arc<Notify>,
}

struct ChannelEntry {
    in_tx: mpsc::Sender<Bytes>,
    closed: Arc<AtomicBool>,
    forwarder: tokio::task::JoinHandle<()>,
}

struct PendingDial {
    target_peer: PeerId,
    tx: oneshot::Sender<Result<Link>>,
}

#[derive(Default)]
struct ClientState {
    session: Option<SessionSenders>,
    limits: Option<Limits>,
    observed: Option<String>,
    turn: Vec<TurnCredential>,
    /// When it came, and whether the server knows the request for another.
    turn_since: u64,
    asks_turn: bool,
    server_peer: Option<PeerId>,
    /// The interface the connection runs over.
    via: Option<String>,
    pending_reqs: HashMap<u64, oneshot::Sender<Result<ServerMsg>>>,
    pending_dials: HashMap<u32, PendingDial>,
    channels: HashMap<u32, ChannelEntry>,
    inbound_links_tx: Option<mpsc::Sender<Link>>,
    last_record: Option<Vec<u8>>,
    active_nameplates: Vec<String>,
}

impl ClientState {
    /// This channel ends. After a new connection, another one may have its
    /// number.
    fn forget(&mut self, chan: u32, closed: &Arc<AtomicBool>) -> Option<ChannelEntry> {
        let same = |e: &ChannelEntry| Arc::ptr_eq(&e.closed, closed);
        self.channels.get(&chan).filter(|e| same(e))?;
        self.channels.remove(&chan)
    }
}

struct Inner {
    ws_url: Url,
    relay_scheme: String,
    authority: String,
    identity: Identity,
    cfg: ClientConfig,
    passes: Mutex<Vec<SignedRelayPass>>,
    state: Mutex<ClientState>,
    next_id: AtomicU64,
    next_odd_chan: AtomicU32,
    conn_tx: watch::Sender<ConnState>,
    signals_tx: broadcast::Sender<(PeerId, serde_json::Value)>,
    shutdown: watch::Sender<bool>,
    held: Weak<Held>,
    /// Someone needs the server: don't wait to try it again.
    hurry: Notify,
}

/// Once nobody has the client any more, nor a link through it, it ends.
struct Held(watch::Sender<bool>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// Client handle to a v2 rendezvous/relay/mailbox server. The connection ends
/// with the last of them, and of the links opened with it.
#[derive(Clone)]
pub struct RendezvousClient {
    inner: Arc<Inner>,
    /// Its own tasks have none: they don't keep it going.
    _held: Option<Arc<Held>>,
}

impl RendezvousClient {
    /// Connect to `ws(s)://host/v2/ws`, authenticate with `identity`, and spawn
    /// a background task that auto-reconnects with backoff on disconnect.
    pub async fn connect(url: impl AsRef<str>, identity: Identity) -> Result<Self> {
        Self::connect_with_config(ClientConfig::new(url.as_ref()), identity).await
    }

    /// Connect with custom [`ClientConfig`].
    pub async fn connect_with_config(cfg: ClientConfig, identity: Identity) -> Result<Self> {
        let (client, own) = Self::new(cfg, identity)?;
        let initial = own.open_and_auth_session().await?;
        let epoch = 1u64;
        let run_handle = own.spawn_session_tasks(initial, epoch);
        tokio::spawn(own.connection_loop(run_handle, epoch));
        Ok(client)
    }

    /// Not connected yet: for others, and for its own tasks.
    fn new(cfg: ClientConfig, identity: Identity) -> Result<(Self, Self)> {
        ensure_crypto_provider();
        let (ws_url, relay_scheme, authority) = normalize_ws_url(&cfg.url)?;
        let (shutdown, _) = watch::channel(false);
        let held = Arc::new(Held(shutdown.clone()));
        let inner = Arc::new(Inner {
            ws_url,
            relay_scheme,
            authority,
            identity,
            passes: Mutex::new(cfg.passes.clone()),
            cfg,
            state: Mutex::new(ClientState::default()),
            next_id: AtomicU64::new(1),
            next_odd_chan: AtomicU32::new(1),
            conn_tx: watch::channel(ConnState::Disconnected).0,
            signals_tx: broadcast::channel(SIGNAL_BROADCAST_CAP).0,
            shutdown,
            held: Arc::downgrade(&held),
            hurry: Notify::new(),
        });
        let own = Self {
            inner: inner.clone(),
            _held: None,
        };
        let _held = Some(held);
        Ok((Self { inner, _held }, own))
    }

    /// Like [`connect`](Self::connect) but never fails on an unreachable
    /// server: the client starts disconnected and keeps retrying in the
    /// background (daemons must start while offline).
    pub fn start(cfg: ClientConfig, identity: Identity) -> Result<Self> {
        let (client, own) = Self::new(cfg, identity)?;
        client.inner.hurry.notify_one();
        // An already-finished "session" sends the loop straight into its
        // reconnect path.
        tokio::spawn(own.connection_loop(tokio::spawn(async {}), 0));
        Ok(client)
    }

    /// Relay address at which peers can dial this node through this server.
    pub fn relay_address(&self) -> Address {
        Address::new(format!(
            "{}://{}/{}",
            self.inner.relay_scheme,
            self.inner.authority,
            self.inner.identity.peer_id()
        ))
        .expect("valid relay address")
    }

    /// Server-advertised limits from the latest authentication challenge.
    pub fn limits(&self) -> Option<Limits> {
        self.inner.state.lock().unwrap().limits.clone()
    }

    /// Observed `ip:port` reported by the server in `welcome`.
    pub fn observed_addr(&self) -> Option<String> {
        self.inner.state.lock().unwrap().observed.clone()
    }

    /// Authenticated server [`PeerId`].
    pub fn server_peer_id(&self) -> Option<PeerId> {
        self.inner.state.lock().unwrap().server_peer
    }

    /// Whether the session to this server is currently open and authenticated.
    pub fn is_connected(&self) -> bool {
        matches!(*self.inner.conn_tx.borrow(), ConnState::Connected(_))
    }

    /// Shut down the client and stop background reconnection.
    pub fn shutdown(&self) {
        self.inner.shutdown.send_replace(true);
        self.inner.state.lock().unwrap().inbound_links_tx = None;
        self.cleanup_session_state();
    }

    /// Ask the server to allocate a fresh nameplate bound to this connection.
    pub async fn claim_nameplate(&self) -> Result<String> {
        let id = self.next_req_id();
        let resp = self
            .request(
                id,
                ClientMsg::ClaimNameplate {
                    id,
                    nameplate: None,
                },
            )
            .await?;
        match resp {
            ServerMsg::Nameplate { nameplate, .. } => {
                let mut st = self.inner.state.lock().unwrap();
                if !st.active_nameplates.contains(&nameplate) {
                    st.active_nameplates.push(nameplate.clone());
                }
                Ok(nameplate)
            }
            ServerMsg::Error { message, .. } => Err(Error::Protocol(message)),
            _ => Err(Error::Protocol(
                "unexpected response to claim_nameplate".into(),
            )),
        }
    }

    /// Release a previously claimed nameplate.
    pub async fn release_nameplate(&self, nameplate: &str) -> Result<()> {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.active_nameplates.retain(|n| n != nameplate);
        }
        self.send_ctl(ClientMsg::ReleaseNameplate {
            nameplate: nameplate.to_string(),
        })
        .await
    }

    /// Send an arbitrary JSON signal payload (<= `limits.max_signal_bytes`) to `to`.
    pub async fn send_signal(&self, to: PeerId, data: serde_json::Value) -> Result<()> {
        if let Some(limits) = self.limits() {
            let size = serde_json::to_vec(&data)
                .map_err(|e| Error::malformed(e.to_string()))?
                .len();
            if size > limits.max_signal_bytes {
                return Err(Error::malformed(format!(
                    "signal payload {size} exceeds max_signal_bytes {}",
                    limits.max_signal_bytes
                )));
            }
        }
        self.send_ctl(ClientMsg::Signal { to, data }).await
    }

    /// Subscribe to incoming signals from peers.
    pub fn signals(&self) -> SignalStream {
        SignalStream {
            rx: self.inner.signals_tx.subscribe(),
        }
    }

    /// Deposit an encrypted mailbox item for `to` with `ttl_secs`. It takes the
    /// place of one with the same `nr` that was left there before.
    pub async fn mailbox_put(&self, to: PeerId, nr: u64, blob: &[u8], ttl: u64) -> Result<()> {
        if let Some(limits) = self.limits() {
            if limits.mailbox_max_items == 0 || limits.mailbox_max_bytes == 0 {
                return Err(Error::Unsupported("mailbox is disabled on server".into()));
            }
            if blob.len() > limits.mailbox_max_bytes {
                return Err(Error::malformed(format!(
                    "mailbox blob {} exceeds limit {}",
                    blob.len(),
                    limits.mailbox_max_bytes
                )));
            }
        }
        let pieces = self.limits().is_some_and(|l| l.mailbox_pieces);
        let (len, mut at) = (blob.len(), 0);
        loop {
            let most = if pieces { MAIL_PIECE } else { len };
            let part = &blob[at..len.min(at + most)];
            let id = self.next_req_id();
            let msg = ClientMsg::MailboxPut {
                id,
                to,
                blob: B64Bytes(part.to_vec()),
                ttl,
                piece: pieces.then_some(Piece { nr, at, len }),
            };
            let ServerMsg::Ok { .. } = self.request_large(id, msg, part.len()).await? else {
                let why = "unexpected response to mailbox_put";
                return Err(Error::Protocol(why.into()));
            };
            at += part.len();
            if at == len {
                return Ok(());
            }
        }
    }

    /// The relay passes that this server can check.
    fn passes_for(&self, limits: &Limits, server: &PeerId) -> Vec<SignedRelayPass> {
        let me = self.inner.identity.peer_id();
        // The server decides what has ended: this clock may be ahead.
        let now = now_secs().saturating_sub(CLOCK_SLACK_SECS);
        self.inner
            .passes
            .lock()
            .unwrap()
            .iter()
            .filter(|p| {
                limits.pass_issuers.contains(&p.body.issuer)
                    && p.body.subject.is_none_or(|s| s == me)
                    && p.body
                        .group
                        .as_ref()
                        .is_none_or(|g| limits.groups.contains(g))
                    && p.body.relay.is_none_or(|r| r == *server)
                    && p.body.not_after > now
            })
            .take(MAX_PASSES_PER_AUTH)
            .cloned()
            .collect()
    }

    /// Replace the relay passes. They are presented on every (re)connect,
    /// and to the current session right away when connected.
    pub async fn set_passes(&self, passes: Vec<SignedRelayPass>) -> Result<Option<RelayUsage>> {
        *self.inner.passes.lock().unwrap() = passes;
        let (Some(limits), Some(server)) = (self.limits(), self.server_peer_id()) else {
            return Ok(None);
        };
        let passes = self.passes_for(&limits, &server);
        let id = self.next_req_id();
        match self.request(id, ClientMsg::Present { id, passes }).await? {
            ServerMsg::RelayUsage { usage, .. } => {
                // It may allow TURN now, or no more.
                if self.inner.state.lock().unwrap().asks_turn {
                    let _ = self.ask_turn().await;
                }
                Ok(Some(usage))
            }
            _ => Err(Error::Protocol("unexpected response to present".into())),
        }
    }

    /// The URL this client connects to.
    pub fn url(&self) -> &str {
        &self.inner.cfg.url
    }

    /// Ask the server to dial `ws://<our public IP>:<port>/v2/ws`. Returns
    /// the URL it tried and the key that answered.
    pub async fn probe(&self, port: u16) -> Result<(String, PeerId)> {
        let id = self.next_req_id();
        match self.request(id, ClientMsg::Probe { id, port }).await? {
            ServerMsg::Probe {
                target,
                server: Some(server),
                ..
            } => Ok((target, server)),
            ServerMsg::Probe { target, error, .. } => Err(Error::NotFound(format!(
                "{target} is not reachable from the server: {}",
                error.unwrap_or_default()
            ))),
            _ => Err(Error::Protocol("unexpected response to probe".into())),
        }
    }

    /// This peer's relay standing and usage on the server.
    pub async fn relay_usage(&self) -> Result<RelayUsage> {
        let id = self.next_req_id();
        match self.request(id, ClientMsg::RelayUsage { id }).await? {
            ServerMsg::RelayUsage { usage, .. } => Ok(usage),
            _ => Err(Error::Protocol("unexpected response to relay_usage".into())),
        }
    }

    /// TURN logins from this server, renewed after half of their time: a way
    /// through TURN ends with the login. Empty if the server gave none at
    /// authentication or for the last passes (it runs no TURN, does not let us
    /// relay, or predates TURN logins: such servers are never asked).
    pub async fn turn_credentials(&self) -> Result<Vec<TurnCredential>> {
        let now = fileshare_core::store::now_secs();
        let (cached, since) = {
            let st = self.inner.state.lock().unwrap();
            (st.turn.clone(), st.turn_since)
        };
        let young = |c: &TurnCredential| {
            let lasts = c.lasts.unwrap_or(c.expires.saturating_sub(since));
            now.saturating_sub(since) < lasts.div_ceil(2)
        };
        if cached.iter().all(young) {
            return Ok(cached);
        }
        self.ask_turn().await
    }

    async fn ask_turn(&self) -> Result<Vec<TurnCredential>> {
        let id = self.next_req_id();
        match self.request(id, ClientMsg::TurnCredentials { id }).await? {
            ServerMsg::TurnCredentials { turn, .. } => {
                let mut st = self.inner.state.lock().unwrap();
                st.turn = turn.clone();
                st.turn_since = fileshare_core::store::now_secs();
                Ok(turn)
            }
            _ => Err(Error::Protocol(
                "unexpected response to turn_credentials".into(),
            )),
        }
    }

    /// The TURN logins received at the last authentication, without asking
    /// the server.
    pub fn cached_turn_credentials(&self) -> Vec<TurnCredential> {
        self.inner.state.lock().unwrap().turn.clone()
    }

    /// List pending mailbox items addressed to our own [`PeerId`].
    pub async fn mailbox_list(&self) -> Result<Vec<MailboxEntry>> {
        let id = self.next_req_id();
        let resp = self.request(id, ClientMsg::MailboxList { id }).await?;
        match resp {
            ServerMsg::Mailbox { items, .. } => Ok(items),
            _ => Err(Error::Protocol(
                "unexpected response to mailbox_list".into(),
            )),
        }
    }

    /// Retrieve a mailbox item that was listed.
    pub async fn mailbox_get(&self, item: &MailboxEntry) -> Result<MailboxItemData> {
        let pieces = self.limits().is_some_and(|l| l.mailbox_pieces);
        let most = if pieces { MAIL_PIECE } else { item.size };
        let mut all = Vec::new();
        loop {
            let id = self.next_req_id();
            let msg = ClientMsg::MailboxGet {
                id,
                mid: item.mid.clone(),
                at: pieces.then_some(all.len()),
            };
            let ServerMsg::MailboxItem { from, blob, .. } =
                self.request_large(id, msg, most).await?
            else {
                let why = "unexpected response to mailbox_get";
                return Err(Error::Protocol(why.into()));
            };
            let last = !pieces || blob.0.is_empty();
            all.extend(blob.0);
            if all.len() == item.size {
                return Ok(MailboxItemData {
                    mid: item.mid.clone(),
                    from,
                    blob: all,
                });
            }
            if last || all.len() > item.size {
                return Err(Error::Protocol("mail isn't as long as it was".into()));
            }
        }
    }

    /// Delete a mailbox item by `mid`.
    pub async fn mailbox_delete(&self, mid: &str) -> Result<()> {
        let id = self.next_req_id();
        let resp = self
            .request(
                id,
                ClientMsg::MailboxDelete {
                    id,
                    mid: mid.to_string(),
                },
            )
            .await?;
        match resp {
            ServerMsg::Ok { .. } => Ok(()),
            _ => Err(Error::Protocol(
                "unexpected response to mailbox_delete".into(),
            )),
        }
    }

    fn next_req_id(&self) -> u64 {
        self.inner.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn alloc_odd_chan(&self) -> u32 {
        let st = self.inner.state.lock().unwrap();
        for _ in 0..65_536 {
            let c = self.inner.next_odd_chan.fetch_add(2, Ordering::Relaxed);
            if c % 2 == 1 && !st.pending_dials.contains_key(&c) && !st.channels.contains_key(&c) {
                return c;
            }
        }
        1
    }

    /// Wait until there's a connection. If there's none, it's tried at once.
    pub async fn connected(&self, timeout: Duration) -> Result<()> {
        if !self.is_connected() {
            self.inner.hurry.notify_one();
        }
        self.wait_connected(timeout).await
    }

    /// Whether anything goes through it, or is about to.
    pub(crate) fn is_busy(&self) -> bool {
        let st = self.inner.state.lock().unwrap();
        !st.channels.is_empty() || !st.pending_dials.is_empty()
    }

    pub(crate) fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    async fn wait_connected(&self, timeout: Duration) -> Result<()> {
        let mut rx = self.inner.conn_tx.subscribe();
        if matches!(*rx.borrow(), ConnState::Connected(_)) {
            return Ok(());
        }
        let mut shut = self.inner.shutdown.subscribe();
        tokio::time::timeout(timeout, async move {
            loop {
                tokio::select! {
                    _ = shut.wait_for(|s| *s) => return Err(Error::Closed),
                    r = rx.changed() => {
                        if r.is_err() {
                            return Err(Error::Closed);
                        }
                        if matches!(*rx.borrow(), ConnState::Connected(_)) {
                            return Ok(());
                        }
                    }
                }
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Make sure the server is still there: a device that slept or changed
    /// networks isn't told that its connection is gone. If the server says
    /// nothing, connect anew; without a connection, try again right away.
    pub(crate) fn check(&self) {
        let session = self.inner.state.lock().unwrap().session.as_ref().map(|s| {
            let heard = s.heard.load(Ordering::Relaxed);
            (heard, s.heard.clone(), s.gone.clone())
        });
        let Some((before, heard, gone)) = session else {
            return self.inner.hurry.notify_one();
        };
        let client = self.clone();
        tokio::spawn(async move {
            let wait = client.inner.cfg.request_timeout / 3;
            let _ = tokio::time::timeout(wait, client.relay_usage()).await;
            if heard.load(Ordering::Relaxed) == before {
                tracing::info!(url = client.url(), "the server went silent; reconnecting");
                gone.notify_one();
            }
        });
    }

    async fn send_ctl(&self, msg: ClientMsg) -> Result<()> {
        let json = msg
            .encode_json()
            .map_err(|e| Error::malformed(e.to_string()))?;
        let tx = {
            let st = self.inner.state.lock().unwrap();
            st.session.as_ref().map(|s| s.ctl_tx.clone())
        }
        .ok_or(Error::Closed)?;
        self.queue(&tx, json).await
    }

    /// Say something once what was said before is on its way, unless the server
    /// takes nothing.
    async fn queue(&self, tx: &mpsc::Sender<HubFrame>, json: String) -> Result<()> {
        use mpsc::error::SendTimeoutError;
        let limit = self.inner.cfg.request_timeout;
        let sent = tx.send_timeout(HubFrame::Text(json), limit).await;
        sent.map_err(|e| match e {
            SendTimeoutError::Closed(_) => Error::Closed,
            SendTimeoutError::Timeout(_) => Error::Timeout,
        })
    }

    async fn request(&self, id: u64, msg: ClientMsg) -> Result<ServerMsg> {
        self.request_large(id, msg, 0).await
    }

    /// One with so many bytes in it, or in its answer: they take their time.
    async fn request_large(&self, id: u64, msg: ClientMsg, len: usize) -> Result<ServerMsg> {
        let json = msg
            .encode_json()
            .map_err(|e| Error::malformed(e.to_string()))?;
        let (resp_tx, resp_rx) = oneshot::channel();
        let tx = {
            let mut st = self.inner.state.lock().unwrap();
            let Some(sess) = st.session.as_ref() else {
                return Err(Error::Closed);
            };
            let tx = sess.ctl_tx.clone();
            st.pending_reqs.insert(id, resp_tx);
            tx
        };
        if let Err(e) = self.queue(&tx, json).await {
            self.inner.state.lock().unwrap().pending_reqs.remove(&id);
            return Err(e);
        }
        let within = self.inner.cfg.request_timeout + Duration::from_secs(len as u64 / SLOWEST);
        match tokio::time::timeout(within, resp_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::Closed),
            Err(_) => {
                self.inner.state.lock().unwrap().pending_reqs.remove(&id);
                Err(Error::Timeout)
            }
        }
    }

    async fn open_and_auth_session(&self) -> Result<AuthedSession> {
        let cfg = &self.inner.cfg;
        let Opened {
            mut stream,
            key,
            via,
        } = open(To {
            url: &self.inner.ws_url,
            authority: &self.inner.authority,
            expected: cfg.expected_server,
            any_key: false,
            timeout: cfg.connect_timeout,
            from: cfg.interface.as_ref(),
        })
        .await?;

        // 1. Read challenge
        let challenge =
            match tokio::time::timeout(self.inner.cfg.connect_timeout, stream.next()).await {
                Ok(Some(Ok(HubFrame::Text(t)))) => ServerMsg::decode_json(&t, MAX_TEXT_FRAME_BYTES)
                    .map_err(|e| Error::Protocol(format!("bad challenge: {e}")))?,
                Ok(Some(Ok(_))) => return Err(Error::Protocol("expected text challenge".into())),
                Ok(Some(Err(e))) => return Err(Error::Io(std::io::Error::other(e))),
                Ok(None) => return Err(Error::Closed),
                Err(_) => return Err(Error::Timeout),
            };

        let (nonce, server_peer, limits, login) = match challenge {
            ServerMsg::Challenge {
                nonce,
                server,
                limits,
                login,
            } => {
                let n: [u8; 32] = nonce
                    .0
                    .try_into()
                    .map_err(|_| Error::Protocol("invalid challenge nonce len".into()))?;
                (n, server, limits, login)
            }
            ServerMsg::Error { code, message, .. } => return Err(map_server_err(&code, &message)),
            _ => {
                return Err(Error::Protocol(
                    "unexpected message instead of challenge".into(),
                ))
            }
        };
        // Whether it's more than what the server says about itself.
        let mut key_known = false;
        if let Some(expected) = self.inner.cfg.expected_server {
            key_known = true;
            if expected != server_peer {
                return Err(Error::Auth(format!(
                    "server identity {server_peer} does not match the expected {expected}"
                )));
            }
        }
        if let Some(key) = key {
            key_known = true;
            if key != server_peer.0 {
                return Err(Error::Auth(format!(
                    "server TLS key does not match challenge identity {server_peer}"
                )));
            }
        }
        // Present only the passes this server can check, so a relay learns
        // nothing about our other groups.
        let passes = self.passes_for(&limits, &server_peer);

        // 2. Send auth
        let input = if key_known && login >= LOGIN_BY_KEY {
            key_login_signing_input(&nonce, &server_peer)
        } else {
            auth_signing_input(&nonce, &self.inner.authority)
        };
        let sig = self.inner.identity.sign(&input);
        let auth_json = ClientMsg::Auth {
            peer: self.inner.identity.peer_id(),
            sig: B64Bytes(sig.to_vec()),
            passes,
        }
        .encode_json()
        .map_err(|e| Error::malformed(e.to_string()))?;

        stream
            .send(HubFrame::Text(auth_json))
            .await
            .map_err(|e| Error::Io(std::io::Error::other(e)))?;

        // 3. Read welcome
        let (observed, turn) =
            match tokio::time::timeout(self.inner.cfg.connect_timeout, stream.next()).await {
                Ok(Some(Ok(HubFrame::Text(t)))) => {
                    match ServerMsg::decode_json(&t, MAX_TEXT_FRAME_BYTES)
                        .map_err(|e| Error::Protocol(e.to_string()))?
                    {
                        ServerMsg::Welcome { observed, turn } => (observed, turn),
                        ServerMsg::Error { code, message, .. } => {
                            return Err(map_server_err(&code, &message));
                        }
                        _ => return Err(Error::Protocol("expected welcome".into())),
                    }
                }
                Ok(Some(Ok(_))) => return Err(Error::Protocol("expected welcome frame".into())),
                Ok(Some(Err(e))) => return Err(Error::Io(std::io::Error::other(e))),
                Ok(None) => return Err(Error::Closed),
                Err(_) => return Err(Error::Timeout),
            };

        Ok(AuthedSession {
            stream,
            via,
            server_peer,
            limits,
            observed,
            turn,
            login,
        })
    }

    fn spawn_session_tasks(&self, sess: AuthedSession, epoch: u64) -> tokio::task::JoinHandle<()> {
        let (ctl_tx, mut ctl_rx) = mpsc::channel::<HubFrame>(DEFAULT_OUTBOUND_QUEUE);
        let (data_tx, mut data_rx) = mpsc::channel::<HubFrame>(DEFAULT_OUTBOUND_QUEUE);
        let (heard, gone) = (Arc::new(AtomicU64::new(0)), Arc::new(Notify::new()));

        {
            let mut st = self.inner.state.lock().unwrap();
            st.session = Some(SessionSenders {
                ctl_tx: ctl_tx.clone(),
                data_tx,
                heard: heard.clone(),
                gone: gone.clone(),
            });
            st.limits = Some(sess.limits);
            st.observed = Some(sess.observed);
            st.turn = sess.turn;
            st.turn_since = fileshare_core::store::now_secs();
            st.asks_turn = sess.login >= LOGIN_BY_KEY;
            st.server_peer = Some(sess.server_peer);
            st.via = sess.via;
        }
        self.inner.conn_tx.send_replace(ConnState::Connected(epoch));

        // Re-publish the last record and re-claim active nameplates whenever a
        // session comes up, including the first one: a publish made while the
        // server was unreachable (e.g. it started after us) only reached the
        // cache.
        let (cached_record, cached_nameplates) = {
            let st = self.inner.state.lock().unwrap();
            (st.last_record.is_some(), st.active_nameplates.clone())
        };
        if cached_record || !cached_nameplates.is_empty() {
            let c = self.clone();
            tokio::spawn(async move {
                // The latest: there may be a newer one by now.
                let last = c.inner.state.lock().unwrap().last_record.clone();
                if let Some(rec) = last {
                    let _ = c
                        .send_ctl(ClientMsg::Publish {
                            record: B64Bytes(rec),
                        })
                        .await;
                }
                for np in cached_nameplates {
                    let id = c.next_req_id();
                    let _ = c
                        .request(
                            id,
                            ClientMsg::ClaimNameplate {
                                id,
                                nameplate: Some(np),
                            },
                        )
                        .await;
                }
            });
        }

        let (mut sink, mut source) = sess.stream.split();
        let mut shut_w = self.inner.shutdown.subscribe();
        let writer = tokio::spawn(async move {
            let all = async {
                loop {
                    let msg = tokio::select! {
                        biased;
                        Some(m) = ctl_rx.recv() => m,
                        Some(m) = data_rx.recv() => m,
                        else => break,
                    };
                    if sink.send(msg).await.is_err() {
                        break;
                    }
                }
                let _ = sink.close().await;
            };
            // What was said before the end still goes out, if it's quick.
            let ended = async {
                let _ = shut_w.wait_for(|s| *s).await;
                tokio::time::sleep(LAST_WORDS).await;
            };
            tokio::select! {
                _ = all => {}
                _ = ended => {}
            }
        });

        let client = self.clone();
        tokio::spawn(async move {
            let mut shut_r = client.inner.shutdown.subscribe();
            loop {
                let next = tokio::select! {
                    _ = shut_r.wait_for(|s| *s) => break,
                    _ = gone.notified() => break,
                    m = source.next() => m,
                };
                if matches!(next, Some(Ok(HubFrame::Text(_) | HubFrame::Binary(_)))) {
                    heard.fetch_add(1, Ordering::Relaxed);
                }
                match next {
                    Some(Ok(HubFrame::Text(text))) => {
                        match ServerMsg::decode_json(&text, MAX_TEXT_FRAME_BYTES) {
                            Ok(msg) => client.handle_server_msg(msg).await,
                            Err(e) => {
                                tracing::debug!("rendezvous ignoring malformed server json: {e}")
                            }
                        }
                    }
                    Some(Ok(HubFrame::Binary(bin))) => {
                        client.handle_server_binary(&bin).await;
                    }
                    Some(Ok(HubFrame::Ping)) => {
                        let _ = ctl_tx.try_send(HubFrame::Ping);
                    }
                    Some(Err(_)) | None => break,
                }
            }
            if !*client.inner.shutdown.borrow() {
                writer.abort();
            }
            client.cleanup_session_state();
        })
    }

    async fn connection_loop(self, active_task: tokio::task::JoinHandle<()>, epoch: u64) {
        self.reconnect(active_task, epoch).await;
        // It may have been let in just as it was shut down.
        self.shutdown();
    }

    /// Until it's shut down.
    async fn reconnect(&self, mut active_task: tokio::task::JoinHandle<()>, mut epoch: u64) {
        let mut backoff = Backoff::new(self.inner.cfg.reconnect_base, self.inner.cfg.reconnect_max);
        let mut shut = self.inner.shutdown.subscribe();

        loop {
            let since = Instant::now();
            tokio::select! {
                _ = &mut active_task => {}
                _ = shut.wait_for(|s| *s) => {
                    active_task.abort();
                    return;
                }
            }
            // One that lets us in and then throws us out isn't asked again
            // and again without a pause.
            if since.elapsed() > self.inner.cfg.reconnect_max {
                backoff.reset();
            }
            loop {
                let delay = backoff.next_delay();
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = self.inner.hurry.notified() => {}
                    _ = shut.wait_for(|s| *s) => return,
                }
                let session = tokio::select! {
                    session = self.open_and_auth_session() => session,
                    _ = shut.wait_for(|s| *s) => return,
                };
                match session {
                    Ok(sess) => {
                        epoch += 1;
                        active_task = self.spawn_session_tasks(sess, epoch);
                        break;
                    }
                    Err(e) => {
                        tracing::debug!("rendezvous reconnect attempt failed: {e}");
                    }
                }
            }
        }
    }

    fn cleanup_session_state(&self) {
        self.inner.conn_tx.send_replace(ConnState::Disconnected);
        let (pending_reqs, pending_dials, channels) = {
            let mut st = self.inner.state.lock().unwrap();
            st.session = None;
            (
                std::mem::take(&mut st.pending_reqs),
                std::mem::take(&mut st.pending_dials),
                std::mem::take(&mut st.channels),
            )
        };
        for (_, tx) in pending_reqs {
            let _ = tx.send(Err(Error::Closed));
        }
        for (_, d) in pending_dials {
            let _ = d.tx.send(Err(Error::Closed));
        }
        for (_, ch) in channels {
            ch.closed.store(true, Ordering::Release);
            ch.forwarder.abort();
        }
    }

    async fn handle_server_msg(&self, msg: ServerMsg) {
        match msg {
            ServerMsg::Ok { id }
            | ServerMsg::Records { id, .. }
            | ServerMsg::Nameplate { id, .. }
            | ServerMsg::Mailbox { id, .. }
            | ServerMsg::MailboxItem { id, .. }
            | ServerMsg::RelayUsage { id, .. }
            | ServerMsg::TurnCredentials { id, .. }
            | ServerMsg::Probe { id, .. } => {
                let tx = self.inner.state.lock().unwrap().pending_reqs.remove(&id);
                if let Some(tx) = tx {
                    let _ = tx.send(Ok(msg));
                }
            }
            ServerMsg::Error {
                id: Some(id),
                code,
                message,
            } => {
                let tx = self.inner.state.lock().unwrap().pending_reqs.remove(&id);
                if let Some(tx) = tx {
                    let _ = tx.send(Err(map_server_err(&code, &message)));
                }
            }
            ServerMsg::Error {
                id: None,
                code,
                message,
            } => {
                tracing::warn!("rendezvous server error ({code}): {message}");
            }
            ServerMsg::Signal { from, data } => {
                let _ = self.inner.signals_tx.send((from, data));
            }
            ServerMsg::RelayIncoming { from, chan } => {
                self.handle_relay_incoming(from, chan).await;
            }
            ServerMsg::RelayReady { chan } => {
                let pending = self.inner.state.lock().unwrap().pending_dials.remove(&chan);
                if let Some(pending) = pending {
                    let remote = format!(
                        "{}://{}/{}",
                        self.inner.relay_scheme, self.inner.authority, pending.target_peer
                    );
                    let link_res = self.create_channel_link(chan, remote);
                    let _ = pending.tx.send(link_res);
                } else {
                    let _ = self.send_ctl(ClientMsg::RelayClose { chan }).await;
                }
            }
            ServerMsg::RelayClose {
                chan,
                code,
                message,
            } => {
                let at = &self.inner.authority;
                let why = match (code.as_deref(), message.unwrap_or_default()) {
                    (None, _) => Error::Io(std::io::ErrorKind::ConnectionRefused.into()),
                    (Some("relay_quota"), _) => {
                        Error::Refused(format!("the quota at the relay {at} is used up"))
                    }
                    (Some("relay_forbidden"), _) => {
                        Error::Refused(format!("the relay {at} takes a pass"))
                    }
                    (Some(code), message) => map_server_err(code, &message),
                };
                let pending = self.inner.state.lock().unwrap().pending_dials.remove(&chan);
                if let Some(p) = pending {
                    let _ = p.tx.send(Err(why));
                }
                let entry = self.inner.state.lock().unwrap().channels.remove(&chan);
                if let Some(entry) = entry {
                    entry.closed.store(true, Ordering::Release);
                    entry.forwarder.abort();
                }
            }
            ServerMsg::Challenge { .. } | ServerMsg::Welcome { .. } => {}
        }
    }

    async fn handle_relay_incoming(&self, from: PeerId, chan: u32) {
        if chan == 0 || !chan.is_multiple_of(2) {
            let _ = self.send_ctl(ClientMsg::RelayClose { chan }).await;
            return;
        }
        let listener_tx = {
            let st = self.inner.state.lock().unwrap();
            st.inbound_links_tx.clone()
        };
        let Some(listener_tx) = listener_tx else {
            let _ = self.send_ctl(ClientMsg::RelayClose { chan }).await;
            return;
        };
        let remote = format!(
            "{}://{}/{}",
            self.inner.relay_scheme, self.inner.authority, from
        );
        let Ok(link) = self.create_channel_link(chan, remote) else {
            let _ = self.send_ctl(ClientMsg::RelayClose { chan }).await;
            return;
        };
        if listener_tx.try_send(link).is_err() {
            let entry = self.inner.state.lock().unwrap().channels.remove(&chan);
            if let Some(e) = entry {
                e.closed.store(true, Ordering::Release);
                e.forwarder.abort();
            }
            let _ = self.send_ctl(ClientMsg::RelayClose { chan }).await;
            return;
        }
        let _ = self.send_ctl(ClientMsg::RelayAccept { chan }).await;
    }

    fn create_channel_link(&self, chan: u32, remote: String) -> Result<Link> {
        // A link is as good as having the client.
        let held = self.inner.held.upgrade().ok_or(Error::Closed)?;
        let inner = self.inner.clone();
        let (data_tx, via) = {
            let st = self.inner.state.lock().unwrap();
            let session = st.session.as_ref().ok_or(Error::Closed)?;
            (session.data_tx.clone(), st.via.clone())
        };

        let (in_tx, in_rx) = mpsc::channel::<Bytes>(DEFAULT_CHANNEL_IN_FRAMES);
        let (out_tx, mut out_rx) = fmpsc::channel::<Vec<u8>>(DEFAULT_CHANNEL_OUT_FRAMES);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_fwd = closed.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(frame) = out_rx.next().await {
                if closed_fwd.load(Ordering::Acquire) {
                    break;
                }
                if data_tx.send(HubFrame::Binary(frame)).await.is_err() {
                    break;
                }
            }
            // Write side shut down or dropped -> queue RelayClose on data_tx so it
            // cannot overtake already-queued binary frames for this channel.
            let was_closed = closed_fwd.swap(true, Ordering::AcqRel);
            if !was_closed {
                if let Ok(json) = (ClientMsg::RelayClose { chan }).encode_json() {
                    let _ = data_tx.send(HubFrame::Text(json)).await;
                }
            }
            inner.state.lock().unwrap().forget(chan, &closed_fwd);
            drop(held);
        });

        {
            let mut st = self.inner.state.lock().unwrap();
            if st.channels.contains_key(&chan) {
                forwarder.abort();
                return Err(Error::Protocol("duplicate relay channel id".into()));
            }
            st.channels.insert(
                chan,
                ChannelEntry {
                    in_tx,
                    closed: closed.clone(),
                    forwarder,
                },
            );
        }

        let stream = RelayStream {
            chan,
            in_rx,
            current: Bytes::new(),
            out_tx,
            closed,
        };
        let transport_name = if self.inner.relay_scheme == "relay+quic" {
            "relay-quic"
        } else {
            "relay-ws"
        };
        Ok(Link {
            io: Box::new(stream),
            info: LinkInfo {
                transport: transport_name.into(),
                remote,
                relayed: true,
                via,
            },
        })
    }

    async fn handle_server_binary(&self, bin: &[u8]) {
        let Ok((chan, payload)) = decode_relay_frame(bin) else {
            return;
        };
        let in_tx = {
            let st = self.inner.state.lock().unwrap();
            st.channels.get(&chan).map(|c| c.in_tx.clone())
        };
        let Some(in_tx) = in_tx else {
            return;
        };
        if !self
            .hand_over(&in_tx, Bytes::copy_from_slice(payload))
            .await
        {
            let entry = self.inner.state.lock().unwrap().channels.remove(&chan);
            if let Some(e) = entry {
                e.closed.store(true, Ordering::Release);
                e.forwarder.abort();
            }
            let _ = self.send_ctl(ClientMsg::RelayClose { chan }).await;
        }
    }

    /// Give a channel what came for it. One that has enough for the moment, as
    /// its disk is slow for example, keeps the server waiting, and with it the
    /// sender. Whether it took it, or takes no more: its end is on its way then.
    async fn hand_over(&self, channel: &mpsc::Sender<Bytes>, data: Bytes) -> bool {
        let mut data = match channel.try_send(data) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Closed(_)) => return true,
            Err(mpsc::error::TrySendError::Full(data)) => data,
        };
        let since = Instant::now();
        while since.elapsed() < STALL && !*self.inner.shutdown.borrow() {
            let brief = Duration::from_millis(500);
            data = match channel.send_timeout(data, brief).await {
                Ok(()) => return true,
                Err(mpsc::error::SendTimeoutError::Closed(_)) => return true,
                Err(mpsc::error::SendTimeoutError::Timeout(data)) => data,
            };
            // The server isn't silent: it's us who don't listen.
            if let Some(session) = &self.inner.state.lock().unwrap().session {
                session.heard.fetch_add(1, Ordering::Relaxed);
            }
        }
        false
    }

    fn parse_relay_addr(&self, addr: &Address) -> Result<PeerId> {
        if addr.scheme() != self.inner.relay_scheme {
            return Err(Error::Unsupported(format!(
                "address scheme {} does not match {}",
                addr.scheme(),
                self.inner.relay_scheme
            )));
        }
        let rest = addr.rest();
        let (host_part, peer_part) = rest
            .split_once('/')
            .ok_or_else(|| Error::malformed(format!("missing peer id in relay address {addr}")))?;
        if host_part != self.inner.authority {
            return Err(Error::NotFound(format!(
                "relay host {host_part} does not match connected server {}",
                self.inner.authority
            )));
        }
        let seg = peer_part
            .rsplit('/')
            .find(|s| !s.is_empty())
            .ok_or_else(|| Error::malformed("empty peer id in relay address"))?;
        PeerId::from_str(seg)
    }
}

struct AuthedSession {
    stream: BoxHubStream,
    via: Option<String>,
    server_peer: PeerId,
    limits: Limits,
    observed: String,
    turn: Vec<TurnCredential>,
    login: u8,
}

#[async_trait]
impl Discovery for RendezvousClient {
    fn name(&self) -> &'static str {
        "rendezvous"
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let bytes = postcard::to_stdvec(record)?;
        {
            self.inner.state.lock().unwrap().last_record = Some(bytes.clone());
        }
        self.check();
        self.send_ctl(ClientMsg::Publish {
            record: B64Bytes(bytes),
        })
        .await
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        let id = self.next_req_id();
        let resp = self
            .request(id, ClientMsg::Lookup { id, peer: *peer })
            .await?;
        match resp {
            ServerMsg::Records { records, .. } => Ok(records
                .into_iter()
                .filter_map(|b| postcard::from_bytes::<SignedPeerRecord>(&b.0).ok())
                .collect()),
            _ => Err(Error::Protocol("unexpected response to lookup".into())),
        }
    }

    async fn claim_nameplate(&self, record: &SignedPeerRecord) -> Result<String> {
        self.publish(record).await?;
        RendezvousClient::claim_nameplate(self).await
    }

    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        // Whenever a session comes up, it claims these: without one now, the
        // nameplate is there as soon as the server is.
        let mine = |keep: bool| {
            let mut st = self.inner.state.lock().unwrap();
            st.active_nameplates.retain(|n| n != nameplate);
            if keep {
                st.active_nameplates.push(nameplate.to_string());
            }
        };
        mine(true);
        self.publish(record).await?;
        let id = self.next_req_id();
        let nameplate = Some(nameplate.to_string());
        let resp = self
            .request(id, ClientMsg::ClaimNameplate { id, nameplate })
            .await?;
        if let ServerMsg::Nameplate { .. } = resp {
            return Ok(());
        }
        mine(false);
        Err(match resp {
            ServerMsg::Error { code, message, .. } => map_server_err(&code, &message),
            _ => Error::Protocol("unexpected response to claim_nameplate".into()),
        })
    }

    async fn release_nameplate(&self, nameplate: &str) {
        let held = self
            .inner
            .state
            .lock()
            .unwrap()
            .active_nameplates
            .iter()
            .any(|n| n == nameplate);
        if held {
            let _ = RendezvousClient::release_nameplate(self, nameplate).await;
        }
    }

    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        // A scanned code opens the app, or wakes it: it may be asked for before
        // there's a connection, or as an old one turns out to be gone.
        let ask = || async {
            self.connected(self.inner.cfg.request_timeout / 2).await?;
            let (id, nameplate) = (self.next_req_id(), nameplate.to_string());
            self.request(id, ClientMsg::LookupNameplate { id, nameplate })
                .await
        };
        let resp = match ask().await {
            Err(Error::Closed) => ask().await?,
            answer => answer?,
        };
        match resp {
            ServerMsg::Records { records, .. } => Ok(records
                .into_iter()
                .filter_map(|b| postcard::from_bytes::<SignedPeerRecord>(&b.0).ok())
                .collect()),
            ServerMsg::Error { code, message, .. } => Err(map_server_err(&code, &message)),
            _ => Err(Error::Protocol(
                "unexpected response to lookup_nameplate".into(),
            )),
        }
    }
}

#[async_trait]
impl Transport for RendezvousClient {
    fn name(&self) -> &'static str {
        if self.inner.relay_scheme == "relay+quic" {
            "relay-quic"
        } else {
            "relay-ws"
        }
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["relay+ws", "relay+wss", "relay+quic"]
    }

    async fn dial(&self, addr: &Address) -> Result<Link> {
        let target_peer = self.parse_relay_addr(addr)?;
        self.connected(Duration::from_secs(3)).await?;

        let chan = self.alloc_odd_chan();
        let (tx, rx) = oneshot::channel();
        let ctl_tx = {
            let mut st = self.inner.state.lock().unwrap();
            let Some(sess) = st.session.as_ref() else {
                return Err(Error::Closed);
            };
            let ctl_tx = sess.ctl_tx.clone();
            st.pending_dials
                .insert(chan, PendingDial { target_peer, tx });
            ctl_tx
        };

        let open_json = ClientMsg::RelayOpen {
            to: target_peer,
            chan,
        }
        .encode_json()
        .map_err(|e| Error::malformed(e.to_string()))?;

        let _waiting = Waiting(self, chan);
        self.queue(&ctl_tx, open_json).await?;
        match tokio::time::timeout(self.inner.cfg.request_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(Error::Closed),
            Err(_) => Err(Error::Timeout),
        }
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = mpsc::channel(DEFAULT_INBOUND_LINKS_CAP);
        self.inner.state.lock().unwrap().inbound_links_tx = Some(tx);
        Ok(Box::new(RelayListener {
            rx,
            addr: self.relay_address(),
        }))
    }
}

/// Someone waits for a channel to open. If they stop, as another way was
/// faster for example, the relay is told.
struct Waiting<'a>(&'a RendezvousClient, u32);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut st = self.0.inner.state.lock().unwrap();
        let close = ClientMsg::RelayClose { chan: self.1 }.encode_json();
        if st.pending_dials.remove(&self.1).is_some() {
            if let (Some(session), Ok(close)) = (&st.session, close) {
                let _ = session.ctl_tx.try_send(HubFrame::Text(close));
            }
        }
    }
}

struct RelayListener {
    rx: mpsc::Receiver<Link>,
    addr: Address,
}

#[async_trait]
impl Listener for RelayListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }

    fn addresses(&self) -> Vec<Address> {
        vec![self.addr.clone()]
    }
}

/// What was written goes out even if it's dropped right after that: only then
/// the relay is told that the channel ends.
struct RelayStream {
    chan: u32,
    in_rx: mpsc::Receiver<Bytes>,
    current: Bytes,
    out_tx: fmpsc::Sender<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

impl AsyncRead for RelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        while self.current.is_empty() {
            match self.in_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(chunk)) => {
                    self.current = chunk;
                }
            }
        }
        let n = self.current.len().min(buf.remaining());
        buf.put_slice(&self.current[..n]);
        self.current.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for RelayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        match Pin::new(&mut self.out_tx).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
            Poll::Ready(Ok(())) => {
                let n = data
                    .len()
                    .min(RELAY_WRITE_CHUNK)
                    .min(MAX_RELAY_PAYLOAD_BYTES);
                let frame = encode_relay_frame(self.chan, &data[..n])
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                Pin::new(&mut self.out_tx)
                    .start_send(frame)
                    .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.out_tx)
            .poll_flush(cx)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.out_tx)
            .poll_close(cx)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))
    }
}

fn normalize_ws_url(raw: &str) -> Result<(Url, String, String)> {
    let mut url =
        Url::parse(raw).map_err(|e| Error::malformed(format!("invalid rendezvous URL: {e}")))?;
    let relay_scheme = match url.scheme() {
        "ws" => "relay+ws".to_string(),
        "wss" => "relay+wss".to_string(),
        "quic" => "relay+quic".to_string(),
        other => {
            return Err(Error::malformed(format!(
                "rendezvous URL scheme must be ws, wss, or quic, got {other}"
            )))
        }
    };
    let host = url
        .host_str()
        .ok_or_else(|| Error::malformed("rendezvous URL missing host"))?
        .to_string();
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host,
    };
    if url.scheme() != "quic" && (url.path().is_empty() || url.path() == "/") {
        url.set_path("/v2/ws");
    }
    Ok((url, relay_scheme, authority))
}

fn map_server_err(code: &str, message: &str) -> Error {
    match code {
        "not_found" | "peer_offline" => Error::NotFound(message.to_string()),
        "auth_failed" | "forbidden" => Error::Auth(message.to_string()),
        "mailbox_disabled" | "relay_disabled" => Error::Unsupported(message.to_string()),
        _ => Error::Protocol(format!("{code}: {message}")),
    }
}
