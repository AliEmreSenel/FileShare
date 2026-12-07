//! Transport-agnostic rendezvous, signalling, relay and mailbox hub, plus
//! the `axum` WebSocket handler mounted at `/v2/ws`.

use crate::proto::{
    auth_signing_input, decode_relay_frame, encode_relay_frame, B64Bytes, ClientMsg, Limits,
    MailboxEntry, ServerMsg, MAX_RELAY_FRAME_BYTES, MAX_TEXT_FRAME_BYTES,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, FromRequestParts,
    },
    http::{header::HOST, request::Parts, HeaderMap},
    routing::MethodRouter,
};
use fileshare_core::{
    discovery::SignedPeerRecord,
    id::PeerId,
    store::now_secs,
    Identity,
};
use futures::{Sink, SinkExt, Stream, StreamExt};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    net::SocketAddr,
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
    pub limits: Limits,
    pub relay_enabled: bool,
    pub mailbox_enabled: bool,
    pub auth_timeout: Duration,
    pub max_connections_per_peer: usize,
    pub max_total_records: usize,
    pub max_total_mailbox_bytes: usize,
    pub max_nameplates_per_conn: usize,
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
        }
    }
}

/// Transport-agnostic WebSocket frame representation.
#[derive(Clone, Debug)]
pub enum HubFrame {
    Text(String),
    Binary(Vec<u8>),
}

/// Transport error passed to [`Hub::serve_stream`].
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct HubTransportError(pub String);

#[derive(Clone)]
enum Outbound {
    Text(String),
    Binary(Vec<u8>),
}

struct ConnHandle {
    peer: PeerId,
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
        self.relay_index.remove(&(pair.opener_conn, pair.opener_chan));
        self.relay_index.remove(&(pair.target_conn, pair.target_chan));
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
}

impl Hub {
    pub fn new(identity: Identity, config: HubConfig) -> Arc<Self> {
        let (shutdown, _) = watch::channel(false);
        Arc::new(Self {
            identity,
            config,
            state: Mutex::new(HubState::default()),
            shutdown,
        })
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
                if let Err(mpsc::error::TrySendError::Full(out)) =
                    tx.try_send(Outbound::Text(json))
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
                        ClientMsg::Auth { peer, sig } => {
                            let sig_arr: [u8; 64] = sig
                                .0
                                .as_slice()
                                .try_into()
                                .map_err(|_| "auth signature must be 64 bytes".to_string())?;
                            let input = auth_signing_input(&nonce, &host);
                            peer.verify(&input, &sig_arr)
                                .map_err(|_| "signature verification failed".to_string())?;
                            Ok(peer)
                        }
                        _ => Err("expected auth message first".to_string()),
                    }
                }
                Some(Ok(HubFrame::Binary(_))) => Err("binary frame before auth".to_string()),
                Some(Err(e)) => Err(e.to_string()),
                None => Err("connection closed before auth".to_string()),
            }
        };

        let authed_peer = match tokio::time::timeout(self.config.auth_timeout, auth_fut).await {
            Ok(Ok(peer)) => peer,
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

        let conn_id_opt: Option<u64> = {
            let mut st = self.state.lock().unwrap();
            let count = st
                .peer_conns
                .get(&authed_peer)
                .map(|v| v.len())
                .unwrap_or(0);
            if count >= self.config.max_connections_per_peer {
                None
            } else {
                st.next_conn_id += 1;
                let cid = st.next_conn_id;
                st.conns.insert(
                    cid,
                    ConnHandle {
                        peer: authed_peer,
                        ctl_tx,
                        data_tx,
                        close_tx,
                        next_even_chan: 2,
                    },
                );
                st.peer_conns.entry(authed_peer).or_default().push(cid);
                st.buckets
                    .entry(authed_peer)
                    .or_insert_with(|| {
                        Arc::new(Mutex::new(TokenBucket::new(
                            self.config.limits.relay_bytes_per_sec,
                        )))
                    });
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
                    st.nameplates
                        .get(&nameplate)
                        .and_then(|slot| st.records.get(&slot.peer))
                        .map(|r| vec![B64Bytes(r.wire.clone())])
                        .unwrap_or_default()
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
                let max_chans = self.config.limits.relay_max_channels;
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
                let target_conn = st
                    .peer_conns
                    .get(&to)
                    .and_then(|v| v.last().copied());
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
                if st.peer_channel_count(&to) >= max_chans {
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
                    rid.and_then(|id| st.remove_relay_by_id(id)).map(
                        |(oc, ochan, tc, tchan)| {
                            if oc == conn_id {
                                (tc, tchan)
                            } else {
                                (oc, ochan)
                            }
                        },
                    )
                };
                if let Some((other_conn, other_chan)) = close_other {
                    self.send_ordered_with_data(other_conn, ServerMsg::RelayClose { chan: other_chan });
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
        peer: PeerId,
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
            let (other_conn, other_chan) = if pair.opener_conn == conn_id {
                (pair.target_conn, pair.target_chan)
            } else {
                (pair.opener_conn, pair.opener_chan)
            };
            let data_tx = st.conns.get(&other_conn).map(|c| c.data_tx.clone());
            let bucket = st.buckets.get(&peer).cloned();
            (rid, other_conn, other_chan, data_tx, bucket)
        };

        let (rid, other_conn, other_chan, Some(data_tx), Some(bucket)) = lookup else {
            return;
        };

        let wait = {
            let mut b = bucket.lock().unwrap();
            match b.reserve(payload.len()) {
                Ok(w) => w,
                Err(()) => return,
            }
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

        let send_res =
            tokio::time::timeout(RELAY_FORWARD_TIMEOUT, data_tx.send(Outbound::Binary(out_frame)))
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

/// Axum WebSocket route handler to mount at `/v2/ws`.
pub fn axum_handler<S>(hub: Arc<Hub>) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
{
    axum::routing::get(
        move |ws: WebSocketUpgrade, MaybeConnectInfo(addr): MaybeConnectInfo, headers: HeaderMap| {
            let hub = hub.clone();
            async move {
                let host = headers
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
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
