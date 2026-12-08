//! Local IPC client implementing [`Backend`] (`IpcBackend`).

use crate::{
    backend::Backend,
    endpoint::Endpoint,
    error::{IpcError, Result},
    protocol::{
        decode_server_message, methods, AcceptParams, BlipAcceptParams, BlipDeviceInfo,
        BlipInteropLevel, BlipLoginCompleteParams, BlipLoginRequestCodeParams, BlipLoginResult,
        BlipRequestCodeResult, BlipSearchParams, BlipSendParams, BlipSetLevelParams, BlipStatus,
        BlipTransferSummary, CancelParams, CodeCreateParams, CodeCreateResult, CodePairParams,
        ConfigGetParams, ConfigSetParams, PeerResult, PeersAddParams, PeersUpdateParams,
        QrImportParams, QrMineResult, RejectParams, RpcError, RpcId, RpcRequest, SendParams,
        SendResult, ServerMessage, StatusResult, TransferIdParams, AllowMeteredParams, SetLimitParams, SetPriorityParams,
    },
    server::{read_line_limited, MAX_IPC_LINE_BYTES},
};
use async_trait::async_trait;
use fileshare_core::{
    discovery::PeerRecord,
    engine::{Event, TransferMap, TransferSummary},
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
    sync::{broadcast, mpsc, oneshot},
};

type PendingMap = Mutex<HashMap<RpcId, oneshot::Sender<std::result::Result<serde_json::Value, RpcError>>>>;

#[derive(Clone, Debug)]
pub struct IpcClientConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl Default for IpcClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(45),
        }
    }
}

/// Async JSON-RPC client implementing [`Backend`] over a local Unix socket or Windows named pipe.
pub struct IpcBackend {
    endpoint: Endpoint,
    cfg: IpcClientConfig,
    next_id: AtomicU64,
    out_tx: mpsc::Sender<String>,
    pending: Arc<PendingMap>,
    events_tx: broadcast::Sender<Event>,
    subscribed: AtomicBool,
    subscribe_lock: tokio::sync::Mutex<()>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl Drop for IpcBackend {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

impl IpcBackend {
    pub async fn connect_default() -> Result<Self> {
        Self::connect(Endpoint::default_local()).await
    }

    pub async fn connect(endpoint: Endpoint) -> Result<Self> {
        Self::connect_with_config(endpoint, IpcClientConfig::default()).await
    }

    pub async fn connect_with_config(endpoint: Endpoint, cfg: IpcClientConfig) -> Result<Self> {
        match &endpoint {
            #[cfg(unix)]
            Endpoint::Unix(path) => {
                let stream = tokio::time::timeout(
                    cfg.connect_timeout,
                    tokio::net::UnixStream::connect(path),
                )
                .await
                .map_err(|_| IpcError::Timeout)??;
                Ok(Self::from_stream(endpoint, cfg, stream))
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
                Ok(Self::from_stream(endpoint, cfg, stream))
            }
            #[cfg(not(windows))]
            Endpoint::Pipe(p) => Err(IpcError::InvalidParams(format!(
                "named pipe {p:?} is not supported on this platform"
            ))),
        }
    }

    fn from_stream<S>(endpoint: Endpoint, cfg: IpcClientConfig, stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (rd, mut wr) = tokio::io::split(stream);
        let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
        let pending: Arc<PendingMap> = Arc::new(Mutex::new(HashMap::new()));
        let (events_tx, _) = broadcast::channel(4096);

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
        let ev2 = events_tx.clone();
        let reader_task = tokio::spawn(async move {
            let mut reader = BufReader::new(rd);
            loop {
                match read_line_limited(&mut reader, MAX_IPC_LINE_BYTES).await {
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
                                    let _ = ev2.send(n.params);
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
        });

        Self {
            endpoint,
            cfg,
            next_id: AtomicU64::new(1),
            out_tx,
            pending,
            events_tx,
            subscribed: AtomicBool::new(false),
            subscribe_lock: tokio::sync::Mutex::new(()),
            reader_task,
            writer_task,
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    async fn call<P: serde::Serialize, R: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: P,
    ) -> Result<R> {
        let params_val = serde_json::to_value(params)?;
        let id = RpcId::Int(self.next_id.fetch_add(1, Ordering::Relaxed) as i64);
        let req = RpcRequest::new(id.clone(), method, params_val);
        let json = serde_json::to_string(&req)?;

        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id.clone(), tx);

        if self.out_tx.send(json).await.is_err() {
            self.pending.lock().unwrap().remove(&id);
            return Err(IpcError::Closed);
        }

        let res = match tokio::time::timeout(self.cfg.request_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => return Err(IpcError::Closed),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                return Err(IpcError::Timeout);
            }
        };

        match res {
            Ok(val) => serde_json::from_value(val).map_err(IpcError::from),
            Err(err) => Err(IpcError::Rpc {
                code: err.code,
                message: err.message,
            }),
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
        if !self.subscribed.load(Ordering::Acquire) {
            let ok: bool = self.call(methods::SUBSCRIBE, serde_json::json!({})).await?;
            if ok {
                self.subscribed.store(true, Ordering::Release);
            }
        }
        Ok(self.events_tx.subscribe())
    }

    async fn transfers_list(&self) -> Result<Vec<TransferSummary>> {
        self.call(methods::TRANSFERS_LIST, serde_json::json!({}))
            .await
    }

    async fn transfers_get(&self, id: TransferId) -> Result<TransferSummary> {
        self.call(methods::TRANSFERS_GET, TransferIdParams { id })
            .await
    }

    async fn transfers_map(&self, id: TransferId) -> Result<TransferMap> {
        self.call(methods::TRANSFERS_MAP, TransferIdParams { id }).await
    }

    async fn send(
        &self,
        to: String,
        paths: Vec<PathBuf>,
        message: Option<String>,
    ) -> Result<TransferId> {
        self.send_as(to, paths, message, None).await
    }

    async fn send_as(
        &self,
        to: String,
        paths: Vec<PathBuf>,
        message: Option<String>,
        from_identity: Option<String>,
    ) -> Result<TransferId> {
        let res: SendResult = self
            .call(
                methods::SEND,
                SendParams {
                    to,
                    paths,
                    message,
                    from_identity,
                },
            )
            .await?;
        Ok(res.id)
    }

    async fn accept(
        &self,
        id: TransferId,
        files: Option<Vec<u32>>,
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

    async fn reject(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        let _: bool = self
            .call(methods::REJECT, RejectParams { id, reason })
            .await?;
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
        let _: bool = self.call(methods::TRANSFERS_SET_LIMIT, SetLimitParams { id, limit }).await?;
        Ok(())
    }

    async fn transfers_set_priority(&self, id: TransferId, files: Vec<u32>, priority: FilePriority) -> Result<()> {
        let _: bool = self.call(methods::TRANSFERS_SET_PRIORITY, SetPriorityParams { id, files, priority }).await?;
        Ok(())
    }

    async fn transfers_allow_metered(&self, id: TransferId, allow: bool) -> Result<()> {
        let _: bool = self.call(methods::TRANSFERS_ALLOW_METERED, AllowMeteredParams { id, allow }).await?;
        Ok(())
    }

    async fn activity(&self, seconds: usize) -> Result<fileshare_core::engine::activity::ActivitySnapshot> {
        self.call(methods::ACTIVITY_GET, crate::protocol::ActivityParams { seconds: Some(seconds) }).await
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        let _: bool = self.call(methods::RETRY, TransferIdParams { id }).await?;
        Ok(())
    }

    async fn cancel(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        let _: bool = self
            .call(methods::CANCEL, CancelParams { id, reason })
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
        let res: PeerResult = self.call(methods::QR_IMPORT, QrImportParams { uri }).await?;
        Ok(res.peer)
    }

    async fn config_get(&self, key: Option<String>) -> Result<serde_json::Value> {
        self.call(methods::CONFIG_GET, ConfigGetParams { key })
            .await
    }

    async fn config_set(
        &self,
        key: String,
        value: serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.call(methods::CONFIG_SET, ConfigSetParams { key, value })
            .await
    }

    async fn shutdown(&self) -> Result<()> {
        let _: bool = self.call(methods::SHUTDOWN, serde_json::json!({})).await?;
        Ok(())
    }

    async fn blip_status(&self) -> Result<BlipStatus> {
        self.call(methods::BLIP_STATUS, serde_json::json!({})).await
    }

    async fn call_ext(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        self.call(method, params).await
    }

    async fn blip_login_request_code(
        &self,
        email: String,
        device_name: Option<String>,
    ) -> Result<BlipRequestCodeResult> {
        self.call(
            methods::BLIP_LOGIN_REQUEST_CODE,
            BlipLoginRequestCodeParams { email, device_name },
        )
        .await
    }

    async fn blip_login_complete(&self, code: String) -> Result<BlipLoginResult> {
        self.call(
            methods::BLIP_LOGIN_COMPLETE,
            BlipLoginCompleteParams { code },
        )
        .await
    }

    async fn blip_logout(&self) -> Result<()> {
        let _: bool = self
            .call(methods::BLIP_LOGOUT, serde_json::json!({}))
            .await?;
        Ok(())
    }

    async fn blip_contacts(&self) -> Result<Vec<BlipDeviceInfo>> {
        self.call(methods::BLIP_CONTACTS, serde_json::json!({}))
            .await
    }

    async fn blip_set_contact(&self, user_id: String, add: bool) -> Result<()> {
        let _: bool = self
            .call(
                methods::BLIP_SET_CONTACT,
                serde_json::json!({ "user_id": user_id, "add": add }),
            )
            .await?;
        Ok(())
    }

    async fn blip_search(&self, query: String, limit: Option<u32>) -> Result<Vec<BlipDeviceInfo>> {
        self.call(methods::BLIP_SEARCH, BlipSearchParams { query, limit })
            .await
    }

    async fn blip_send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
        let res: SendResult = self
            .call(methods::BLIP_SEND, BlipSendParams { to, paths })
            .await?;
        Ok(res.id)
    }

    async fn blip_accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()> {
        let _: bool = self
            .call(methods::BLIP_ACCEPT, BlipAcceptParams { id, dest })
            .await?;
        Ok(())
    }

    async fn blip_reject(&self, id: TransferId) -> Result<()> {
        let _: bool = self
            .call(methods::BLIP_REJECT, TransferIdParams { id })
            .await?;
        Ok(())
    }

    async fn blip_pause(&self, id: TransferId) -> Result<()> {
        let _: bool = self
            .call(methods::BLIP_PAUSE, TransferIdParams { id })
            .await?;
        Ok(())
    }

    async fn blip_resume(&self, id: TransferId) -> Result<()> {
        let _: bool = self
            .call(methods::BLIP_RESUME, TransferIdParams { id })
            .await?;
        Ok(())
    }

    async fn blip_cancel(&self, id: TransferId) -> Result<()> {
        let _: bool = self
            .call(methods::BLIP_CANCEL, TransferIdParams { id })
            .await?;
        Ok(())
    }

    async fn blip_transfers(&self) -> Result<Vec<BlipTransferSummary>> {
        self.call(methods::BLIP_TRANSFERS, serde_json::json!({}))
            .await
    }

    async fn blip_set_level(&self, level: BlipInteropLevel) -> Result<BlipStatus> {
        self.call(methods::BLIP_SET_LEVEL, BlipSetLevelParams { level })
            .await
    }
}
