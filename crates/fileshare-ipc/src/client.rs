//! Local IPC client implementing [`Backend`] (`IpcBackend`).

use crate::{
    backend::Backend,
    endpoint::Endpoint,
    error::{IpcError, Result},
    protocol::{
        decode_server_message, methods, AcceptParams, AllowMeteredParams, CancelParams,
        CodeCreateParams, CodeCreateResult, CodePairParams, CodeRevokeParams, ConfigGetParams,
        ConfigSetParams, DiscoverableParams, FilesParams, PathParams, PeerParams, PeerResult,
        PeersAddParams, PeersBlockParams, PeersUpdateParams, QrImportParams, QrMineResult,
        RpcError, RpcId, RpcRequest, SendParams, SendResult, ServerMessage, SetLimitParams,
        SetPriorityParams, StatusResult, TransferIdParams,
    },
    server::{read_line_limited, MAX_IPC_LINE_BYTES},
};
use async_trait::async_trait;
use fileshare_core::{
    discovery::PeerRecord,
    engine::{Event, FileSummary, Item, Ranges, TransferMap, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::{FilePriority, PeerEntry},
    transport::Address,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{broadcast, mpsc, oneshot, watch},
};

type PendingMap =
    Mutex<HashMap<RpcId, oneshot::Sender<std::result::Result<serde_json::Value, RpcError>>>>;

#[derive(Clone, Debug)]
pub struct IpcClientConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    /// Keep reconnecting when the daemon goes away (it was restarted or
    /// updated), re-subscribing to events. Off, a lost connection stays
    /// lost and the event stream ends, which is what one-shot tools want.
    pub reconnect: bool,
}

impl Default for IpcClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(45),
            reconnect: false,
        }
    }
}

/// One connection to the daemon (or the daemon's to a module).
pub(crate) struct Conn {
    out_tx: mpsc::Sender<String>,
    pending: Arc<PendingMap>,
    /// Becomes `true` when the connection is gone.
    pub(crate) closed: watch::Receiver<bool>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl Conn {
    #[cfg_attr(not(any(unix, windows)), allow(unused_variables))]
    async fn open(
        endpoint: &Endpoint,
        cfg: &IpcClientConfig,
        events_tx: &broadcast::Sender<Event>,
    ) -> Result<Self> {
        match endpoint {
            #[cfg(unix)]
            Endpoint::Unix(path) => {
                let stream = tokio::time::timeout(
                    cfg.connect_timeout,
                    tokio::net::UnixStream::connect(path),
                )
                .await
                .map_err(|_| IpcError::Timeout)??;
                Ok(Self::start(stream, events_tx.clone(), MAX_IPC_LINE_BYTES))
            }
            #[cfg(not(unix))]
            Endpoint::Unix(p) => Err(IpcError::InvalidParams(format!(
                "unix socket {} is not supported on this platform",
                p.display()
            ))),
            #[cfg(windows)]
            Endpoint::Pipe(pipe_name) => {
                let deadline = tokio::time::Instant::now() + cfg.connect_timeout;
                let stream = loop {
                    match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe_name) {
                        Ok(c) => break c,
                        Err(e) if e.raw_os_error() == Some(231) => {
                            // ERROR_PIPE_BUSY
                            if tokio::time::Instant::now() >= deadline {
                                return Err(IpcError::Timeout);
                            }
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        Err(e) => return Err(IpcError::Io(e)),
                    }
                };
                Ok(Self::start(stream, events_tx.clone(), MAX_IPC_LINE_BYTES))
            }
            #[cfg(not(windows))]
            Endpoint::Pipe(p) => Err(IpcError::InvalidParams(format!(
                "named pipe {p:?} is not supported on this platform"
            ))),
        }
    }

    /// `longest` is how long a line from there may be.
    pub(crate) fn start<S>(stream: S, events_tx: broadcast::Sender<Event>, longest: usize) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (rd, mut wr) = tokio::io::split(stream);
        let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
        let pending: Arc<PendingMap> = Arc::new(Mutex::new(HashMap::new()));
        let (closed_tx, closed) = watch::channel(false);

        let writer_task = tokio::spawn(async move {
            while let Some(line) = out_rx.recv().await {
                if wr.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
                if wr.write_all(b"\n").await.is_err() {
                    break;
                }
                if wr.flush().await.is_err() {
                    break;
                }
            }
        });

        let p2 = pending.clone();
        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::new(rd);
            loop {
                match read_line_limited(&mut reader, longest).await {
                    Ok(Some(line)) => {
                        if line.trim().is_empty() {
                            continue;
                        }
                        match decode_server_message(&line) {
                            Ok(ServerMessage::Response(resp)) => {
                                let tx = p2.lock().unwrap().remove(&resp.id);
                                if let Some(tx) = tx {
                                    let res = match (resp.result, resp.error) {
                                        (_, Some(err)) => Err(err),
                                        (Some(v), None) => Ok(v),
                                        (None, None) => Ok(serde_json::Value::Null),
                                    };
                                    let _ = tx.send(res);
                                }
                            }
                            Ok(ServerMessage::Notification(n)) => {
                                if n.method == "event" {
                                    let _ = events_tx.send(n.params);
                                }
                            }
                            Err(e) => {
                                tracing::warn!("ignoring malformed IPC message from server: {e}");
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!("IPC reader error: {e}");
                        break;
                    }
                }
            }
            p2.lock().unwrap().clear();
            let _ = closed_tx.send(true);
        });

        Self {
            out_tx,
            pending,
            closed,
            reader_task,
            writer_task,
        }
    }

    pub(crate) async fn call_value(
        &self,
        id: RpcId,
        method: &str,
        params: serde_json::Value,
        timeout: Duration,
    ) -> Result<serde_json::Value> {
        let json = serde_json::to_string(&RpcRequest::new(id.clone(), method, params))?;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id.clone(), tx);
        // Also if nobody waits for the answer any more.
        let _asked = Asked(&self.pending, &id);
        let mut closed = self.closed.clone();
        let answer = async {
            // One that doesn't listen has no more room for questions.
            self.out_tx.send(json).await.ok()?;
            tokio::select! {
                biased;
                r = rx => r.ok(),
                // Asked too late for the reader to drop the question.
                _ = closed.wait_for(|c| *c) => None,
            }
        };
        match tokio::time::timeout(timeout, answer).await {
            Ok(Some(Ok(v))) => Ok(v),
            Ok(Some(Err(err))) => Err(IpcError::Rpc {
                code: err.code,
                message: err.message,
            }),
            Ok(None) => Err(IpcError::Closed),
            Err(_) => Err(IpcError::Timeout),
        }
    }
}

struct Asked<'a>(&'a PendingMap, &'a RpcId);

impl Drop for Asked<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(self.1);
    }
}

/// What the connection, the reconnect loop and the client share.
struct Shared {
    endpoint: Endpoint,
    cfg: IpcClientConfig,
    next_id: AtomicU64,
    conn: Mutex<Option<Arc<Conn>>>,
    /// Whoever reads the events has the sender: once nobody does any more,
    /// those who wait for some get to know.
    events_tx: broadcast::WeakSender<Event>,
    subscribed: AtomicBool,
    /// `true` while connected.
    up: watch::Sender<bool>,
}

impl Shared {
    fn next_id(&self) -> RpcId {
        RpcId::Int(self.next_id.fetch_add(1, Ordering::Relaxed) as i64)
    }
}

/// Async JSON-RPC client implementing [`Backend`] over a local Unix socket or Windows named pipe.
pub struct IpcBackend {
    shared: Arc<Shared>,
    subscribe_lock: tokio::sync::Mutex<()>,
    reconnector: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for IpcBackend {
    fn drop(&mut self) {
        if let Some(t) = &self.reconnector {
            t.abort();
        }
        self.shared.conn.lock().unwrap().take();
    }
}

impl IpcBackend {
    pub async fn connect(endpoint: Endpoint) -> Result<Self> {
        Self::connect_with_config(endpoint, IpcClientConfig::default()).await
    }

    pub async fn connect_with_config(endpoint: Endpoint, cfg: IpcClientConfig) -> Result<Self> {
        let (events_tx, _) = broadcast::channel(4096);
        let conn = Conn::open(&endpoint, &cfg, &events_tx).await?;
        Ok(Self::with(conn, endpoint, cfg, events_tx))
    }

    /// Talk to the daemon over a connection made elsewhere.
    pub fn over(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        let (events_tx, _) = broadcast::channel(4096);
        let conn = Conn::start(stream, events_tx.clone(), MAX_IPC_LINE_BYTES);
        let nowhere = Endpoint::unix(PathBuf::new());
        Self::with(conn, nowhere, IpcClientConfig::default(), events_tx)
    }

    fn with(
        conn: Conn,
        endpoint: Endpoint,
        cfg: IpcClientConfig,
        events_tx: broadcast::Sender<Event>,
    ) -> Self {
        let reconnect = cfg.reconnect;
        let (up, _) = watch::channel(true);
        let shared = Arc::new(Shared {
            endpoint,
            cfg,
            next_id: AtomicU64::new(1),
            conn: Mutex::new(Some(Arc::new(conn))),
            events_tx: events_tx.downgrade(),
            subscribed: AtomicBool::new(false),
            up,
        });
        let reconnector =
            reconnect.then(|| tokio::spawn(reconnect_loop(Arc::downgrade(&shared), events_tx)));
        Self {
            shared,
            subscribe_lock: tokio::sync::Mutex::new(()),
            reconnector,
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.shared.endpoint
    }

    async fn call<P: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R> {
        let params_val = serde_json::to_value(params)?;
        let conn = self.current_conn().await?;
        let val = conn
            .call_value(
                self.shared.next_id(),
                method,
                params_val,
                self.shared.cfg.request_timeout,
            )
            .await?;
        serde_json::from_value(val).map_err(IpcError::from)
    }

    /// The live connection. While reconnecting, wait a moment for it: a
    /// daemon restart takes about a second.
    async fn current_conn(&self) -> Result<Arc<Conn>> {
        let live = || {
            self.shared
                .conn
                .lock()
                .unwrap()
                .clone()
                .filter(|c| !*c.closed.borrow())
        };
        if let Some(c) = live() {
            return Ok(c);
        }
        if self.reconnector.is_none() {
            return Err(IpcError::Closed);
        }
        let mut up = self.shared.up.subscribe();
        let _ = tokio::time::timeout(self.shared.cfg.connect_timeout, up.wait_for(|u| *u)).await;
        live().ok_or(IpcError::Closed)
    }
}

/// Reconnect whenever the connection is lost, until the client is dropped.
async fn reconnect_loop(shared: std::sync::Weak<Shared>, events_tx: broadcast::Sender<Event>) {
    loop {
        let Some(mut closed) = shared
            .upgrade()
            .and_then(|s| s.conn.lock().unwrap().as_ref().map(|c| c.closed.clone()))
        else {
            return;
        };
        if closed.wait_for(|c| *c).await.is_err() {
            return;
        }
        {
            let Some(s) = shared.upgrade() else { return };
            s.conn.lock().unwrap().take();
            s.up.send_replace(false);
            tracing::warn!(endpoint = %s.endpoint, "lost the connection to fileshared; reconnecting");
        }
        let mut delay = Duration::from_millis(250);
        loop {
            tokio::time::sleep(delay).await;
            let Some(s) = shared.upgrade() else { return };
            match Conn::open(&s.endpoint, &s.cfg, &events_tx).await {
                Ok(conn) => {
                    if s.subscribed.load(Ordering::Acquire) {
                        let sub = conn
                            .call_value(
                                s.next_id(),
                                methods::SUBSCRIBE,
                                serde_json::json!({}),
                                s.cfg.request_timeout,
                            )
                            .await;
                        if let Err(e) = sub {
                            tracing::debug!("re-subscribing after reconnect failed: {e}");
                            delay = (delay * 2).min(Duration::from_secs(5));
                            continue;
                        }
                    }
                    *s.conn.lock().unwrap() = Some(Arc::new(conn));
                    s.up.send_replace(true);
                    // Whatever happened meanwhile.
                    let _ = events_tx.send(Event::Missed);
                    tracing::info!(endpoint = %s.endpoint, "reconnected to fileshared");
                    break;
                }
                Err(e) => {
                    tracing::debug!("reconnecting to fileshared: {e}");
                    delay = (delay * 2).min(Duration::from_secs(5));
                }
            }
        }
    }
}

#[async_trait]
impl Backend for IpcBackend {
    async fn status(&self) -> Result<StatusResult> {
        self.call(methods::STATUS, serde_json::json!({})).await
    }

    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        let _g = self.subscribe_lock.lock().await;
        if !self.shared.subscribed.load(Ordering::Acquire) {
            let ok: bool = self.call(methods::SUBSCRIBE, serde_json::json!({})).await?;
            if ok {
                self.shared.subscribed.store(true, Ordering::Release);
            }
        }
        let events = self.shared.events_tx.upgrade();
        Ok(events.ok_or(IpcError::Closed)?.subscribe())
    }

    fn connection_state(&self) -> Option<watch::Receiver<bool>> {
        self.reconnector
            .as_ref()
            .map(|_| self.shared.up.subscribe())
    }

    async fn transfers_list(&self) -> Result<Vec<TransferSummary>> {
        self.call(methods::TRANSFERS_LIST, serde_json::json!({}))
            .await
    }

    async fn transfers_get(&self, id: TransferId) -> Result<TransferSummary> {
        self.call(methods::TRANSFERS_GET, TransferIdParams { id })
            .await
    }

    async fn transfers_files(
        &self,
        id: TransferId,
        from: u64,
        most: usize,
    ) -> Result<Vec<FileSummary>> {
        let folder = String::new();
        let p = FilesParams {
            id,
            folder,
            from,
            most,
        };
        self.call(methods::TRANSFERS_FILES, p).await
    }

    async fn transfers_browse(
        &self,
        id: TransferId,
        folder: String,
        from: u64,
        most: usize,
    ) -> Result<Vec<Item>> {
        let p = FilesParams {
            id,
            folder,
            from,
            most,
        };
        self.call(methods::TRANSFERS_BROWSE, p).await
    }

    async fn transfers_picked(&self) -> Result<Vec<PathBuf>> {
        self.call(methods::TRANSFERS_PICKED, serde_json::json!({}))
            .await
    }

    async fn transfers_brought(&self, path: PathBuf) -> Result<Option<TransferSummary>> {
        self.call(methods::TRANSFERS_BROUGHT, PathParams { path })
            .await
    }

    async fn transfers_map(&self, id: TransferId) -> Result<TransferMap> {
        self.call(methods::TRANSFERS_MAP, TransferIdParams { id })
            .await
    }

    async fn send_as(&self, p: SendParams) -> Result<TransferId> {
        let res: SendResult = self.call(methods::SEND, p).await?;
        Ok(res.id)
    }

    async fn accept(
        &self,
        id: TransferId,
        files: Option<Ranges>,
        dest_dir: Option<PathBuf>,
    ) -> Result<()> {
        let _: bool = self
            .call(
                methods::ACCEPT,
                AcceptParams {
                    id,
                    files,
                    dest_dir,
                },
            )
            .await?;
        Ok(())
    }

    async fn reject(&self, id: TransferId) -> Result<()> {
        let _: bool = self.call(methods::REJECT, TransferIdParams { id }).await?;
        Ok(())
    }

    async fn pause(&self, id: TransferId) -> Result<()> {
        let _: bool = self.call(methods::PAUSE, TransferIdParams { id }).await?;
        Ok(())
    }

    async fn resume(&self, id: TransferId) -> Result<()> {
        let _: bool = self.call(methods::RESUME, TransferIdParams { id }).await?;
        Ok(())
    }

    async fn transfers_set_limit(&self, id: TransferId, limit: Option<u64>) -> Result<()> {
        let _: bool = self
            .call(methods::TRANSFERS_SET_LIMIT, SetLimitParams { id, limit })
            .await?;
        Ok(())
    }

    async fn transfers_set_priority(
        &self,
        id: TransferId,
        files: Ranges,
        priority: FilePriority,
    ) -> Result<()> {
        let _: bool = self
            .call(
                methods::TRANSFERS_SET_PRIORITY,
                SetPriorityParams {
                    id,
                    files,
                    priority,
                },
            )
            .await?;
        Ok(())
    }

    async fn transfers_allow_metered(&self, id: TransferId, allow: bool) -> Result<()> {
        let _: bool = self
            .call(
                methods::TRANSFERS_ALLOW_METERED,
                AllowMeteredParams { id, allow },
            )
            .await?;
        Ok(())
    }

    async fn activity(
        &self,
        seconds: usize,
    ) -> Result<fileshare_core::engine::activity::ActivitySnapshot> {
        self.call(
            methods::ACTIVITY_GET,
            crate::protocol::ActivityParams {
                seconds: Some(seconds),
            },
        )
        .await
    }

    async fn retry(&self, id: TransferId) -> Result<TransferId> {
        let new: SendResult = self.call(methods::RETRY, TransferIdParams { id }).await?;
        Ok(new.id)
    }

    async fn finish_without(&self, id: TransferId) -> Result<()> {
        let _: bool = self
            .call(methods::FINISH_WITHOUT, TransferIdParams { id })
            .await?;
        Ok(())
    }

    async fn cancel(&self, id: TransferId, delete: bool) -> Result<()> {
        let _: bool = self
            .call(methods::CANCEL, CancelParams { id, delete })
            .await?;
        Ok(())
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        let _: bool = self.call(methods::REMOVE, TransferIdParams { id }).await?;
        Ok(())
    }

    async fn peers_list(&self) -> Result<Vec<PeerEntry>> {
        self.call(methods::PEERS_LIST, serde_json::json!({})).await
    }

    async fn peers_update(&self, params: PeersUpdateParams) -> Result<()> {
        let _: bool = self.call(methods::PEERS_UPDATE, params).await?;
        Ok(())
    }

    async fn peers_add(
        &self,
        peer: PeerId,
        addresses: Vec<Address>,
        name: Option<String>,
    ) -> Result<()> {
        let _: bool = self
            .call(
                methods::PEERS_ADD,
                PeersAddParams {
                    peer,
                    addresses,
                    name,
                },
            )
            .await?;
        Ok(())
    }

    async fn peers_nearby(&self) -> Result<Vec<PeerRecord>> {
        self.call(methods::PEERS_NEARBY, serde_json::json!({}))
            .await
    }

    async fn peers_discoverable(&self, secs: u64) -> Result<()> {
        let _: bool = (self.call(methods::PEERS_DISCOVERABLE, DiscoverableParams { secs })).await?;
        Ok(())
    }

    async fn peers_remove(&self, peer: PeerId) -> Result<()> {
        let _: bool = self
            .call(methods::PEERS_REMOVE, PeerParams { peer })
            .await?;
        Ok(())
    }

    async fn peers_block(&self, peer: PeerId, blocked: bool) -> Result<()> {
        let _: bool = self
            .call(methods::PEERS_BLOCK, PeersBlockParams { peer, blocked })
            .await?;
        Ok(())
    }

    async fn code_revoke(&self, code: String) -> Result<()> {
        let _: bool = self
            .call(methods::CODE_REVOKE, CodeRevokeParams { code })
            .await?;
        Ok(())
    }

    async fn code_create(&self, ttl_secs: Option<u64>) -> Result<CodeCreateResult> {
        self.call(methods::CODE_CREATE, CodeCreateParams { ttl_secs })
            .await
    }

    async fn code_pair(&self, code: String) -> Result<PeerId> {
        let res: PeerResult = self
            .call(methods::CODE_PAIR, CodePairParams { code })
            .await?;
        Ok(res.peer)
    }

    async fn qr_mine(&self) -> Result<String> {
        let res: QrMineResult = self.call(methods::QR_MINE, serde_json::json!({})).await?;
        Ok(res.uri)
    }

    async fn qr_import(&self, uri: String) -> Result<PeerId> {
        let res: PeerResult = self
            .call(methods::QR_IMPORT, QrImportParams { uri })
            .await?;
        Ok(res.peer)
    }

    async fn config_get(&self, key: Option<String>) -> Result<serde_json::Value> {
        self.call(methods::CONFIG_GET, ConfigGetParams { key })
            .await
    }

    async fn config_set(&self, key: String, value: serde_json::Value) -> Result<serde_json::Value> {
        self.call(methods::CONFIG_SET, ConfigSetParams { key, value })
            .await
    }

    async fn shutdown(&self) -> Result<()> {
        let _: bool = self.call(methods::SHUTDOWN, serde_json::json!({})).await?;
        Ok(())
    }

    async fn call_ext(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        self.call(method, params).await
    }
}
