//! In-process [`Backend`] implementation wrapping `fileshare_core::engine::Node`.

use crate::{
    backend::Backend,
    error::{IpcError, Result},
    protocol::{
        BlipDeviceInfo, BlipInteropLevel, BlipLoginResult, BlipRequestCodeResult, BlipStatus,
        BlipTransferSummary, CodeCreateResult, PeersUpdateParams, StatusResult,
    },
    qr::{format_code_qr, format_peer_qr, parse_qr_uri, ParsedQr},
};
use async_trait::async_trait;
use fileshare_core::{
    crypto::PakeCode,
    discovery::{Discovery, DiscoverySet, PeerRecord},
    engine::{AcceptOptions, Event, Node, SendOptions, TransferMap, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::PeerEntry,
    transport::Address,
    Error as CoreError,
};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::{broadcast, watch};

/// Hook for `config.get` / `config.set` on [`EmbeddedBackend`].
///
/// The daemon provides a TOML-backed implementation; embedded callers get a
/// read-only view of [`fileshare_core::engine::NodeConfig`] by default.
pub trait ConfigHandler: Send + Sync + 'static {
    fn get(&self, key: Option<&str>) -> Result<serde_json::Value>;
    fn set(&self, key: &str, value: serde_json::Value) -> Result<serde_json::Value>;
}

struct DefaultConfigHandler {
    node: Node,
}

impl ConfigHandler for DefaultConfigHandler {
    fn get(&self, key: Option<&str>) -> Result<serde_json::Value> {
        let cfg = self.node.config();
        let obj = serde_json::json!({
            "display_name": cfg.display_name,
            "state_dir": cfg.state_dir,
            "download_dir": cfg.download_dir,
            "chunk_size": cfg.chunk_size,
            "max_inflight": cfg.max_inflight,
            "keep_partial_on_cancel": cfg.keep_partial_on_cancel,
        });
        match key {
            None => Ok(obj),
            Some(k) => match obj.get(k) {
                Some(v) => Ok(serde_json::json!({ k: v })),
                None => Err(IpcError::NotFound(format!("unknown config key {k:?}"))),
            },
        }
    }

    fn set(&self, _key: &str, _value: serde_json::Value) -> Result<serde_json::Value> {
        Err(IpcError::Protocol(
            "config.set is not supported in embedded one-shot mode".into(),
        ))
    }
}

/// Hook for `blip.*` IPC methods and Blip event bridging on [`EmbeddedBackend`].
#[async_trait]
pub trait BlipHandler: Send + Sync + 'static {
    fn subscribe(&self) -> broadcast::Receiver<Event>;
    fn transfer_meta(&self, id: TransferId) -> Option<(String, String)>;
    async fn transfers_list(&self) -> Result<Vec<BlipTransferSummary>>;
    async fn transfer_get(&self, id: TransferId) -> Result<BlipTransferSummary>;
    async fn status(&self) -> Result<BlipStatus>;
    async fn login_request_code(
        &self,
        email: String,
        device_name: Option<String>,
    ) -> Result<BlipRequestCodeResult>;
    async fn login_complete(&self, code: String) -> Result<BlipLoginResult>;
    async fn logout(&self) -> Result<()>;
    async fn contacts(&self) -> Result<Vec<BlipDeviceInfo>>;
    /// Add or remove a Blip account as a contact on the Blip server.
    async fn set_contact(&self, _user_id: String, _add: bool) -> Result<()> {
        Err(IpcError::Protocol("Blip contacts are not supported".into()))
    }
    async fn search(&self, query: String, limit: Option<u32>) -> Result<Vec<BlipDeviceInfo>>;
    async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId>;
    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()>;
    async fn reject(&self, id: TransferId) -> Result<()>;
    async fn pause(&self, id: TransferId) -> Result<()>;
    async fn resume(&self, id: TransferId) -> Result<()>;
    async fn cancel(&self, id: TransferId) -> Result<()>;
    /// Try a failed Blip transfer again.
    async fn retry(&self, _id: TransferId) -> Result<()> {
        Err(IpcError::Protocol("retrying Blip transfers is not supported".into()))
    }
    async fn remove(&self, id: TransferId) -> Result<()>;
    async fn set_level(&self, level: BlipInteropLevel) -> Result<BlipStatus>;
}

/// Serves extra IPC methods under a prefix (see
/// [`EmbeddedBackend::with_method_handler`]).
#[async_trait]
pub trait MethodHandler: Send + Sync + 'static {
    async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value>;
}

/// [`Backend`] backed directly by an in-process [`Node`].
pub struct EmbeddedBackend {
    node: Node,
    config_handler: Arc<dyn ConfigHandler>,
    blip_handler: Option<Arc<dyn BlipHandler>>,
    method_handlers: Vec<(String, Arc<dyn MethodHandler>)>,
    merged_events: broadcast::Sender<Event>,
    bridge_started: AtomicBool,
    bridge_stop_tx: watch::Sender<bool>,
    shutdown_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    version: String,
}

impl Drop for EmbeddedBackend {
    fn drop(&mut self) {
        let _ = self.bridge_stop_tx.send(true);
    }
}

impl EmbeddedBackend {
    pub fn new(node: Node) -> Self {
        let config_handler = Arc::new(DefaultConfigHandler { node: node.clone() });
        let (merged_events, _) = broadcast::channel(4096);
        let (bridge_stop_tx, _) = watch::channel(false);
        Self {
            node,
            config_handler,
            blip_handler: None,
            method_handlers: Vec::new(),
            merged_events,
            bridge_started: AtomicBool::new(false),
            bridge_stop_tx,
            shutdown_hook: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Route methods starting with `prefix` (e.g. `"relay."`) to `handler`.
    pub fn with_method_handler(mut self, prefix: impl Into<String>, handler: Arc<dyn MethodHandler>) -> Self {
        self.method_handlers.push((prefix.into(), handler));
        self
    }

    pub fn with_blip_handler(mut self, handler: Arc<dyn BlipHandler>) -> Self {
        self.blip_handler = Some(handler);
        self.ensure_event_bridge();
        self
    }

    fn ensure_event_bridge(&self) {
        let Some(ref blip) = self.blip_handler else {
            return;
        };
        if self.bridge_started.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let mut node_rx = self.node.subscribe();
            let mut blip_rx = blip.subscribe();
            let tx = self.merged_events.clone();
            let mut stop_node = self.bridge_stop_tx.subscribe();
            let mut stop_blip = self.bridge_stop_tx.subscribe();
            let tx2 = tx.clone();
            handle.spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_node.changed() => break,
                        res = node_rx.recv() => match res {
                            Ok(ev) => { let _ = tx.send(ev); }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            });
            handle.spawn(async move {
                loop {
                    tokio::select! {
                        _ = stop_blip.changed() => break,
                        res = blip_rx.recv() => match res {
                            Ok(ev) => { let _ = tx2.send(ev); }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            });
        } else {
            self.bridge_started.store(false, Ordering::Release);
        }
    }

    fn require_blip(&self) -> Result<&Arc<dyn BlipHandler>> {
        self.blip_handler.as_ref().ok_or_else(|| {
            IpcError::Core(CoreError::Unsupported(
                "Blip interoperability is not enabled in this build".into(),
            ))
        })
    }

    /// Register discovery backends on the node (the node is the single
    /// source of truth for discovery).
    pub fn with_discovery(self, discovery: DiscoverySet) -> Self {
        for d in discovery.backends() {
            if !self.node.discovery_names().contains(&d.name()) {
                self.node.add_discovery(d.clone());
            }
        }
        self
    }

    pub fn add_discovery(&self, d: Arc<dyn Discovery>) {
        self.node.add_discovery(d);
    }

    pub fn with_config_handler(mut self, handler: Arc<dyn ConfigHandler>) -> Self {
        self.config_handler = handler;
        self
    }

    pub fn with_shutdown_hook(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.shutdown_hook = Some(Arc::new(hook));
        self
    }

    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    pub fn node(&self) -> &Node {
        &self.node
    }

    async fn resolve_target(&self, to: &str) -> Result<PeerId> {
        let trimmed = to.trim();
        if trimmed.is_empty() {
            return Err(IpcError::InvalidParams("empty target".into()));
        }

        // 1. Direct PeerId.
        if let Ok(peer) = trimmed.parse::<PeerId>() {
            return Ok(peer);
        }

        // 2. QR / fileshare URI.
        if trimmed.starts_with("fileshare://") {
            return self.qr_import(trimmed.to_string()).await;
        }

        // 3. Known peer book by exact handle or unique display name.
        let peers = self.node.peers();
        if let Some(p) = peers
            .iter()
            .find(|p| p.handle.as_deref() == Some(trimmed))
            .and_then(|p| p.peer)
        {
            return Ok(p);
        }
        let name_matches: Vec<PeerId> = peers
            .iter()
            .filter(|p| p.name.as_deref() == Some(trimmed))
            .filter_map(|p| p.peer)
            .collect();
        if name_matches.len() == 1 {
            return Ok(name_matches[0]);
        } else if name_matches.len() > 1 {
            return Err(IpcError::InvalidParams(format!(
                "multiple peers share name {trimmed:?}; specify peer id"
            )));
        }

        // 4. Handle resolution via discovery if it looks like a handle (`@` or `:`).
        if trimmed.contains('@') || trimmed.contains(':') {
            let recs = self.node.resolve_handle(trimmed).await;
            if let Some(rec) = recs.into_iter().next() {
                return Ok(rec.peer);
            }
        }

        // 5. PAKE transfer code (e.g. `4721-violet-otter-tango`).
        if let Ok(code) = PakeCode::parse(trimmed) {
            return self
                .node
                .pair_with_code(&code, &[])
                .await
                .map_err(IpcError::from);
        }

        // 6. Fallback handle lookup for bare handles.
        let recs = self.node.resolve_handle(trimmed).await;
        if let Some(rec) = recs.into_iter().next() {
            let peer = rec.peer;
            self.node.add_peer_record(&rec);
            return Ok(peer);
        }

        Err(IpcError::NotFound(format!(
            "cannot resolve peer, handle, or code {trimmed:?}"
        )))
    }
}

#[async_trait]
impl Backend for EmbeddedBackend {
    async fn status(&self) -> Result<StatusResult> {
        let peer_id = self.node.peer_id();
        Ok(StatusResult {
            peer_id,
            fingerprint: peer_id.fingerprint(),
            name: self.node.display_name(),
            listen: self.node.listen_addresses(),
            discovery: self
                .node
                .discovery_names()
                .into_iter()
                .map(str::to_string)
                .collect(),
            version: self.version.clone(),
        })
    }

    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        if self.blip_handler.is_some() {
            self.ensure_event_bridge();
            Ok(self.merged_events.subscribe())
        } else {
            Ok(self.node.subscribe())
        }
    }

    async fn transfers_list(&self) -> Result<Vec<TransferSummary>> {
        let mut list = self.node.transfers();
        if let Some(ref blip) = self.blip_handler {
            if let Ok(blip_list) = blip.transfers_list().await {
                for b in blip_list {
                    if !list.iter().any(|t| t.id == b.summary.id) {
                        list.push(b.summary);
                    }
                }
            }
        }
        Ok(list)
    }

    async fn transfers_map(&self, id: TransferId) -> Result<TransferMap> {
        Ok(self.node.transfer_map(&id).unwrap_or_default())
    }

    async fn transfers_get(&self, id: TransferId) -> Result<TransferSummary> {
        if let Some(t) = self.node.transfer(&id) {
            return Ok(t);
        }
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                return blip.transfer_get(id).await.map(|b| b.summary);
            }
        }
        Err(IpcError::NotFound(format!("transfer {id} not found")))
    }

    async fn send(
        &self,
        to: String,
        paths: Vec<PathBuf>,
        message: Option<String>,
    ) -> Result<TransferId> {
        if paths.is_empty() {
            return Err(IpcError::InvalidParams("paths cannot be empty".into()));
        }
        let trimmed = to.trim();
        if trimmed.to_ascii_lowercase().starts_with("blip:") {
            let blip = self.require_blip()?;
            return blip.send(trimmed.to_string(), paths).await;
        }
        let peer = self.resolve_target(&to).await?;
        let id = self
            .node
            .send(
                peer,
                paths,
                SendOptions {
                    message,
                    chunk_size: None,
                },
            )
            .await?;
        Ok(id)
    }

    async fn accept(
        &self,
        id: TransferId,
        files: Option<Vec<u32>>,
        dest_dir: Option<PathBuf>,
    ) -> Result<()> {
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                if files.as_ref().is_some_and(|f| !f.is_empty()) {
                    return Err(IpcError::Core(CoreError::Unsupported(
                        "Blip transfers do not support partial file selection".into(),
                    )));
                }
                return blip.accept(id, dest_dir).await;
            }
        }
        self.node.accept(id, AcceptOptions { files, dest_dir })?;
        Ok(())
    }

    async fn reject(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                return blip.reject(id).await;
            }
        }
        self.node
            .reject(id, reason.unwrap_or_else(|| "rejected by user".into()))?;
        Ok(())
    }

    async fn pause(&self, id: TransferId) -> Result<()> {
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                return blip.pause(id).await;
            }
        }
        self.node.pause(id)?;
        Ok(())
    }

    async fn resume(&self, id: TransferId) -> Result<()> {
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                return blip.resume(id).await;
            }
        }
        self.node.resume(id)?;
        Ok(())
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                return blip.retry(id).await;
            }
        }
        self.node.retry(id)?;
        Ok(())
    }

    async fn cancel(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                return blip.cancel(id).await;
            }
        }
        self.node
            .cancel(id, reason.unwrap_or_else(|| "cancelled by user".into()))?;
        Ok(())
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        if let Some(ref blip) = self.blip_handler {
            if blip.transfer_meta(id).is_some() {
                return blip.remove(id).await;
            }
        }
        self.node.remove(id)?;
        Ok(())
    }

    async fn peers_list(&self) -> Result<Vec<PeerEntry>> {
        Ok(self.node.peers())
    }

    async fn peers_update(&self, params: PeersUpdateParams) -> Result<()> {
        self.node.set_peer(params.peer, |e| {
            if let Some(name) = params.name {
                e.nickname = !name.is_empty();
                e.name = if name.is_empty() { None } else { Some(name) };
            }
            if let Some(verified) = params.verified {
                e.verified = verified;
            }
            if let Some(auto_accept) = params.auto_accept {
                e.auto_accept = auto_accept;
            }
            if let Some(dest_dir) = params.dest_dir {
                e.dest_dir = dest_dir;
            }
        });
        Ok(())
    }

    async fn peers_add(
        &self,
        peer: PeerId,
        addresses: Vec<Address>,
        name: Option<String>,
    ) -> Result<()> {
        self.node.add_peer_record(&PeerRecord {
            peer,
            seq: 0,
            expires_at: u64::MAX,
            name: name.clone(),
            handle: None,
            addresses,
        });
        if let Some(name) = name {
            self.node.set_peer(peer, |e| {
                if e.name.is_none() {
                    e.name = Some(name);
                }
            });
        }
        Ok(())
    }

    async fn peers_nearby(&self) -> Result<Vec<PeerRecord>> {
        Ok(self.node.nearby().await)
    }

    async fn code_create(&self, ttl_secs: Option<u64>) -> Result<CodeCreateResult> {
        let ttl = Duration::from_secs(ttl_secs.unwrap_or(600).clamp(10, 86_400));
        let code = self.node.create_code(ttl).await?;
        let code_str = code.to_string();
        let qr_uri = format_code_qr(&code_str, &self.node.listen_addresses());
        Ok(CodeCreateResult {
            code: code_str,
            qr_uri,
        })
    }

    async fn code_pair(&self, code: String) -> Result<PeerId> {
        let trimmed = code.trim();
        if trimmed.starts_with("fileshare://") {
            return self.qr_import(trimmed.to_string()).await;
        }
        let parsed = PakeCode::parse(trimmed)?;
        let peer = self.node.pair_with_code(&parsed, &[]).await?;
        Ok(peer)
    }

    async fn qr_mine(&self) -> Result<String> {
        let peer = self.node.peer_id();
        let addrs = self.node.listen_addresses();
        let name = self.node.display_name();
        Ok(format_peer_qr(&peer, &addrs, name.as_deref()))
    }

    async fn qr_import(&self, uri: String) -> Result<PeerId> {
        match parse_qr_uri(&uri)? {
            ParsedQr::Peer {
                peer,
                addresses,
                name,
            } => {
                self.node.add_peer_record(&PeerRecord {
                    peer,
                    seq: 0,
                    expires_at: u64::MAX,
                    name: name.clone(),
                    handle: None,
                    addresses,
                });
                self.node.set_peer(peer, |e| {
                    e.verified = true;
                    if e.name.is_none() {
                        e.name = name;
                    }
                });
                Ok(peer)
            }
            ParsedQr::Code { code, addresses } => {
                let peer = self.node.pair_with_code(&code, &addresses).await?;
                Ok(peer)
            }
        }
    }

    async fn config_get(&self, key: Option<String>) -> Result<serde_json::Value> {
        self.config_handler.get(key.as_deref())
    }

    async fn config_set(
        &self,
        key: String,
        value: serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.config_handler.set(&key, value)
    }

    async fn call_ext(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        match self.method_handlers.iter().find(|(p, _)| method.starts_with(p.as_str())) {
            Some((_, h)) => h.call(method, params).await,
            None => Err(IpcError::Rpc {
                code: crate::error::codes::METHOD_NOT_FOUND,
                message: format!("unknown method {method:?}"),
            }),
        }
    }

    async fn shutdown(&self) -> Result<()> {
        let _ = self.bridge_stop_tx.send(true);
        self.node.shutdown();
        if let Some(hook) = &self.shutdown_hook {
            hook();
        }
        Ok(())
    }

    fn blip_transfer_meta(&self, id: TransferId) -> Option<(String, String)> {
        self.blip_handler
            .as_ref()
            .and_then(|h| h.transfer_meta(id))
    }

    async fn blip_status(&self) -> Result<BlipStatus> {
        match &self.blip_handler {
            Some(h) => h.status().await,
            None => Ok(BlipStatus {
                available: false,
                enabled: false,
                level: BlipInteropLevel::Off,
                logged_in: false,
                connected: false,
                user_id: None,
                email: None,
                device_id: None,
                origin: None,
                last_error: None,
            }),
        }
    }

    async fn blip_login_request_code(
        &self,
        email: String,
        device_name: Option<String>,
    ) -> Result<BlipRequestCodeResult> {
        self.require_blip()?
            .login_request_code(email, device_name)
            .await
    }

    async fn blip_login_complete(&self, code: String) -> Result<BlipLoginResult> {
        self.require_blip()?.login_complete(code).await
    }

    async fn blip_logout(&self) -> Result<()> {
        self.require_blip()?.logout().await
    }

    async fn blip_contacts(&self) -> Result<Vec<BlipDeviceInfo>> {
        self.require_blip()?.contacts().await
    }

    async fn blip_set_contact(&self, user_id: String, add: bool) -> Result<()> {
        self.require_blip()?.set_contact(user_id, add).await
    }

    async fn blip_search(&self, query: String, limit: Option<u32>) -> Result<Vec<BlipDeviceInfo>> {
        self.require_blip()?.search(query, limit).await
    }

    async fn blip_send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
        self.require_blip()?.send(to, paths).await
    }

    async fn blip_accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()> {
        self.require_blip()?.accept(id, dest).await
    }

    async fn blip_reject(&self, id: TransferId) -> Result<()> {
        self.require_blip()?.reject(id).await
    }

    async fn blip_pause(&self, id: TransferId) -> Result<()> {
        self.require_blip()?.pause(id).await
    }

    async fn blip_resume(&self, id: TransferId) -> Result<()> {
        self.require_blip()?.resume(id).await
    }

    async fn blip_cancel(&self, id: TransferId) -> Result<()> {
        self.require_blip()?.cancel(id).await
    }

    async fn blip_transfers(&self) -> Result<Vec<BlipTransferSummary>> {
        self.require_blip()?.transfers_list().await
    }

    async fn blip_set_level(&self, level: BlipInteropLevel) -> Result<BlipStatus> {
        self.require_blip()?.set_level(level).await
    }
}
