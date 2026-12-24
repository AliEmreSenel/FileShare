//! In-process [`Backend`] implementation wrapping `fileshare_core::engine::Node`.

use crate::{
    backend::Backend,
    error::{IpcError, Result},
    protocol::{CodeCreateResult, PeersUpdateParams, SendParams, StatusResult},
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
        atomic::{AtomicBool, AtomicUsize, Ordering},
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

/// Serves extra IPC methods under a prefix (see
/// [`EmbeddedBackend::with_method_handler`]).
#[async_trait]
pub trait MethodHandler: Send + Sync + 'static {
    async fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value>;
}

/// Transfers with devices that don't speak FileShare (Bluetooth file
/// transfer, modules'), listed and controlled like FileShare's own.
/// Each bridge owns its transfer ids; [`EmbeddedBackend`] routes by them,
/// and `send` by target.
#[async_trait]
pub trait TransferBridge: Send + Sync + 'static {
    /// What users call these transfers, for messages ("Bluetooth").
    fn name(&self) -> &'static str;
    /// Whether a `send` target (`bluetooth://...`) is ours.
    fn handles(&self, to: &str) -> bool;
    fn owns(&self, id: TransferId) -> bool;
    fn subscribe(&self) -> broadcast::Receiver<Event>;
    async fn list(&self) -> Result<Vec<TransferSummary>>;
    async fn get(&self, id: TransferId) -> Result<TransferSummary>;
    async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId>;
    /// [`Self::send`] with what else the user chose.
    async fn send_as(&self, p: SendParams) -> Result<TransferId> {
        self.send(p.to, p.paths).await
    }
    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()>;
    async fn reject(&self, id: TransferId) -> Result<()>;
    async fn cancel(&self, id: TransferId) -> Result<()>;
    async fn remove(&self, id: TransferId) -> Result<()>;
    /// Whether [`Self::pause`] works for this one.
    fn pauses(&self, _id: TransferId) -> bool {
        false
    }
    async fn pause(&self, _id: TransferId) -> Result<()> {
        Err(not_for(self.name(), "pausing"))
    }
    async fn resume(&self, _id: TransferId) -> Result<()> {
        Err(not_for(self.name(), "resuming"))
    }
    async fn retry(&self, _id: TransferId) -> Result<()> {
        Err(not_for(self.name(), "retrying"))
    }
}

fn not_for(bridge: &str, what: &str) -> IpcError {
    IpcError::Core(CoreError::Unsupported(format!(
        "{bridge} transfers don't support {what}"
    )))
}

/// Optional multi-identity router handling secondary identity sends, transfers, and events.
#[async_trait]
pub trait IdentityBackend: Send + Sync + 'static {
    fn subscribe(&self) -> broadcast::Receiver<Event>;
    fn transfers_list(&self) -> Vec<TransferSummary>;
    fn transfer_get(&self, id: TransferId) -> Option<TransferSummary>;
    fn transfer_map(&self, id: TransferId) -> Option<TransferMap>;
    fn owns_transfer(&self, id: TransferId) -> bool;
    async fn send_as(
        &self,
        from_identity: Option<&str>,
        to_peer: PeerId,
        contact: Option<PeerEntry>,
        paths: Vec<PathBuf>,
        opts: SendOptions,
    ) -> Option<Result<TransferId>>;
    fn accept(&self, id: TransferId, opts: AcceptOptions) -> Option<Result<()>>;
    fn reject(&self, id: TransferId, reason: String) -> Option<Result<()>>;
    fn pause(&self, id: TransferId) -> Option<Result<()>>;
    fn resume(&self, id: TransferId) -> Option<Result<()>>;
    fn retry(&self, id: TransferId) -> Option<Result<()>>;
    fn cancel(&self, id: TransferId, reason: String) -> Option<Result<()>>;
    fn remove(&self, id: TransferId) -> Option<Result<()>>;
    /// The node holding transfer `id`, if it is one of these identities'.
    fn owner_node(&self, _id: TransferId) -> Option<Node> {
        None
    }
}

/// [`Backend`] backed directly by an in-process [`Node`].
pub struct EmbeddedBackend {
    node: Node,
    config_handler: Arc<dyn ConfigHandler>,
    bridges: Vec<Arc<dyn TransferBridge>>,
    identity_backend: Option<Arc<dyn IdentityBackend>>,
    method_handlers: Vec<(String, Arc<dyn MethodHandler>)>,
    merged_events: broadcast::Sender<Event>,
    node_bridge_started: AtomicBool,
    /// How many of `bridges` have their events forwarded.
    bridges_forwarded: AtomicUsize,
    identity_bridge_started: AtomicBool,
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
    /// The node holding transfer `id`: one of the extra identities', or ours.
    fn owner(&self, id: TransferId) -> Node {
        self.identity_backend
            .as_ref()
            .and_then(|idb| idb.owner_node(id))
            .unwrap_or_else(|| self.node.clone())
    }

    /// The bridge holding transfer `id`, if it isn't FileShare's own.
    fn bridge_of(&self, id: TransferId) -> Option<&Arc<dyn TransferBridge>> {
        self.bridges.iter().find(|b| b.owns(id))
    }

    fn not_bridged(&self, id: TransferId, what: &str) -> Result<()> {
        match self.bridge_of(id) {
            Some(b) => Err(not_for(b.name(), what)),
            None => Ok(()),
        }
    }

    pub fn new(node: Node) -> Self {
        let config_handler = Arc::new(DefaultConfigHandler { node: node.clone() });
        let (merged_events, _) = broadcast::channel(4096);
        let (bridge_stop_tx, _) = watch::channel(false);
        Self {
            node,
            config_handler,
            bridges: Vec::new(),
            identity_backend: None,
            method_handlers: Vec::new(),
            merged_events,
            node_bridge_started: AtomicBool::new(false),
            bridges_forwarded: AtomicUsize::new(0),
            identity_bridge_started: AtomicBool::new(false),
            bridge_stop_tx,
            shutdown_hook: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Route methods starting with `prefix` (e.g. `"relay."`) to `handler`.
    pub fn with_method_handler(
        mut self,
        prefix: impl Into<String>,
        handler: Arc<dyn MethodHandler>,
    ) -> Self {
        self.method_handlers.push((prefix.into(), handler));
        self
    }

    /// Show and control another kind of transfer (see [`TransferBridge`]).
    pub fn with_transfer_bridge(mut self, bridge: Arc<dyn TransferBridge>) -> Self {
        self.bridges.push(bridge);
        self.ensure_event_bridge();
        self
    }

    pub fn with_identity_backend(mut self, handler: Arc<dyn IdentityBackend>) -> Self {
        self.identity_backend = Some(handler);
        self.ensure_event_bridge();
        self
    }

    fn spawn_forwarder(
        handle: &tokio::runtime::Handle,
        mut rx: broadcast::Receiver<Event>,
        tx: broadcast::Sender<Event>,
        mut stop: watch::Receiver<bool>,
    ) {
        handle.spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    res = rx.recv() => match res {
                        Ok(ev) => { let _ = tx.send(ev); }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        });
    }

    fn ensure_event_bridge(&self) {
        if self.bridges.is_empty() && self.identity_backend.is_none() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if !self.node_bridge_started.swap(true, Ordering::AcqRel) {
            Self::spawn_forwarder(
                &handle,
                self.node.subscribe(),
                self.merged_events.clone(),
                self.bridge_stop_tx.subscribe(),
            );
        }
        let started = self
            .bridges_forwarded
            .swap(self.bridges.len(), Ordering::AcqRel);
        for bridge in self.bridges.iter().skip(started) {
            Self::spawn_forwarder(
                &handle,
                bridge.subscribe(),
                self.merged_events.clone(),
                self.bridge_stop_tx.subscribe(),
            );
        }
        if let Some(ref idb) = self.identity_backend {
            if !self.identity_bridge_started.swap(true, Ordering::AcqRel) {
                Self::spawn_forwarder(
                    &handle,
                    idb.subscribe(),
                    self.merged_events.clone(),
                    self.bridge_stop_tx.subscribe(),
                );
            }
        }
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
            metered: self.node.is_metered(),
            pause_on_metered: self.node.pause_on_metered(),
            limits: self.node.rate_limits(),
        })
    }

    async fn subscribe(&self) -> Result<broadcast::Receiver<Event>> {
        if !self.bridges.is_empty() || self.identity_backend.is_some() {
            self.ensure_event_bridge();
            Ok(self.merged_events.subscribe())
        } else {
            Ok(self.node.subscribe())
        }
    }

    fn pauses(&self, id: TransferId) -> bool {
        self.bridge_of(id).is_none_or(|b| b.pauses(id))
    }
    async fn transfers_list(&self) -> Result<Vec<TransferSummary>> {
        let mut list = self.node.transfers();
        if let Some(ref idb) = self.identity_backend {
            for t in idb.transfers_list() {
                if !list.iter().any(|x| x.id == t.id) {
                    list.push(t);
                }
            }
        }
        for bridge in &self.bridges {
            if let Ok(theirs) = bridge.list().await {
                for t in theirs {
                    if !list.iter().any(|x| x.id == t.id) {
                        list.push(t);
                    }
                }
            }
        }
        Ok(list)
    }

    async fn transfers_map(&self, id: TransferId) -> Result<TransferMap> {
        if let Some(ref idb) = self.identity_backend {
            if let Some(m) = idb.transfer_map(id) {
                return Ok(m);
            }
        }
        Ok(self.node.transfer_map(&id).unwrap_or_default())
    }

    async fn transfers_get(&self, id: TransferId) -> Result<TransferSummary> {
        if let Some(t) = self.node.transfer(&id) {
            return Ok(t);
        }
        if let Some(ref idb) = self.identity_backend {
            if let Some(t) = idb.transfer_get(id) {
                return Ok(t);
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            return bridge.get(id).await;
        }
        Err(IpcError::NotFound(format!("transfer {id} not found")))
    }

    async fn send(
        &self,
        to: String,
        paths: Vec<PathBuf>,
        message: Option<String>,
    ) -> Result<TransferId> {
        let p = SendParams {
            to,
            paths,
            message,
            ..SendParams::default()
        };
        self.send_as(p).await
    }

    async fn send_as(&self, mut p: SendParams) -> Result<TransferId> {
        if p.paths.is_empty() {
            return Err(IpcError::InvalidParams("paths cannot be empty".into()));
        }
        p.to = p.to.trim().into();
        if let Some(bridge) = self.bridges.iter().find(|b| b.handles(&p.to)) {
            return bridge.send_as(p).await;
        }
        let SendParams {
            to,
            paths,
            message,
            from_identity,
            modules,
        } = p;
        let trimmed = to.as_str();
        if let Some((id, _)) = trimmed
            .split_once("://")
            .filter(|(id, _)| *id != "fileshare")
        {
            return Err(IpcError::Core(CoreError::Unsupported(format!(
                "nothing here sends to {id}://. It may need a module"
            ))));
        }
        let peer = self.resolve_target(&to).await?;
        let contact = self.node.peers().into_iter().find(|p| p.peer == Some(peer));
        let chosen_identity = from_identity
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| contact.as_ref().and_then(|c| c.preferred_identity.clone()));
        let opts = SendOptions {
            message,
            chunk_size: None,
            modules,
        };
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb
                .send_as(
                    chosen_identity.as_deref(),
                    peer,
                    contact,
                    paths.clone(),
                    opts.clone(),
                )
                .await
            {
                return res;
            }
        } else if let Some(slug) = chosen_identity.as_deref() {
            if slug != "default" {
                return Err(IpcError::InvalidParams(format!(
                    "multi-identity routing unavailable for {slug:?}"
                )));
            }
        }
        // Returns once the transfer exists; it shows as preparing (with
        // progress) while its files are hashed.
        let id = self.node.start_send(peer, paths, opts).await?;
        Ok(id)
    }

    async fn accept(
        &self,
        id: TransferId,
        files: Option<Vec<u32>>,
        dest_dir: Option<PathBuf>,
    ) -> Result<()> {
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb.accept(
                id,
                AcceptOptions {
                    files: files.clone(),
                    dest_dir: dest_dir.clone(),
                },
            ) {
                return res;
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            // Every file, as the app's offer sheet sends it, is no choice.
            if let Some(files) = files.filter(|f| !f.is_empty()) {
                let every: std::collections::BTreeSet<u32> = bridge
                    .get(id)
                    .await?
                    .files
                    .iter()
                    .map(|f| f.index)
                    .collect();
                if files.into_iter().collect::<std::collections::BTreeSet<_>>() != every {
                    return Err(not_for(bridge.name(), "choosing files"));
                }
            }
            return bridge.accept(id, dest_dir).await;
        }
        self.node.accept(id, AcceptOptions { files, dest_dir })?;
        Ok(())
    }

    async fn reject(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        let msg = reason.unwrap_or_else(|| "rejected by user".into());
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb.reject(id, msg.clone()) {
                return res;
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            return bridge.reject(id).await;
        }
        self.node.reject(id, msg)?;
        Ok(())
    }

    async fn pause(&self, id: TransferId) -> Result<()> {
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb.pause(id) {
                return res;
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            return bridge.pause(id).await;
        }
        self.node.pause(id)?;
        Ok(())
    }

    async fn resume(&self, id: TransferId) -> Result<()> {
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb.resume(id) {
                return res;
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            return bridge.resume(id).await;
        }
        self.node.resume(id)?;
        Ok(())
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb.retry(id) {
                return res;
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            return bridge.retry(id).await;
        }
        self.node.retry(id)?;
        Ok(())
    }

    async fn cancel(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        let msg = reason.unwrap_or_else(|| "cancelled by user".into());
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb.cancel(id, msg.clone()) {
                return res;
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            return bridge.cancel(id).await;
        }
        self.node.cancel(id, msg)?;
        Ok(())
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        if let Some(ref idb) = self.identity_backend {
            if let Some(res) = idb.remove(id) {
                return res;
            }
        }
        if let Some(bridge) = self.bridge_of(id) {
            return bridge.remove(id).await;
        }
        self.node.remove(id)?;
        Ok(())
    }

    async fn peers_list(&self) -> Result<Vec<PeerEntry>> {
        Ok(self.node.peers())
    }

    async fn peers_remove(&self, peer: PeerId) -> Result<()> {
        if !self.node.remove_peer(&peer) {
            return Err(IpcError::NotFound(format!(
                "no contact {}",
                peer.fingerprint()
            )));
        }
        Ok(())
    }

    async fn peers_block(&self, peer: PeerId, blocked: bool) -> Result<()> {
        self.node.block_peer(peer, blocked);
        Ok(())
    }

    async fn code_revoke(&self, code: String) -> Result<()> {
        let nameplate = code
            .trim()
            .split('-')
            .next()
            .unwrap_or_default()
            .to_string();
        self.node.revoke_code(&nameplate).await;
        Ok(())
    }

    async fn peers_update(&self, mut params: PeersUpdateParams) -> Result<()> {
        // The engine auto-accepts only from verified devices: say so instead
        // of storing a switch that does nothing.
        if params.auto_accept == Some(true) && params.verified != Some(true) {
            let verified = self
                .node
                .peers()
                .iter()
                .any(|p| p.peer == Some(params.peer) && p.verified);
            if !verified {
                return Err(IpcError::InvalidParams(
                    "Verify this device first: files are only accepted automatically from verified devices.".into(),
                ));
            }
        }
        if params.verified == Some(false) {
            // Distrusting a device also stops accepting its files unasked.
            params.auto_accept = Some(false);
        }
        let (peer, limits) = (params.peer, params.limits.take());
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
            if let Some(preferred_identity) = params.preferred_identity {
                e.preferred_identity = preferred_identity
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            }
        });
        if let Some(limits) = limits {
            let clean = |l: Option<u64>| l.filter(|&l| l > 0);
            let limits = fileshare_core::store::RateLimits {
                upload: clean(limits.upload),
                download: clean(limits.download),
            };
            self.node.set_peer_rate_limits(peer, limits);
        }
        Ok(())
    }

    async fn transfers_set_limit(&self, id: TransferId, limit: Option<u64>) -> Result<()> {
        self.not_bridged(id, "speed limits")?;
        Ok(self.owner(id).set_transfer_rate_limit(id, limit)?)
    }

    async fn transfers_set_priority(
        &self,
        id: TransferId,
        files: Vec<u32>,
        priority: fileshare_core::store::FilePriority,
    ) -> Result<()> {
        self.not_bridged(id, "file priorities")?;
        Ok(self.owner(id).set_file_priority(id, &files, priority)?)
    }

    async fn transfers_allow_metered(&self, id: TransferId, allow: bool) -> Result<()> {
        self.not_bridged(id, "mobile data settings")?;
        Ok(self.owner(id).set_allow_metered(id, allow)?)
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

    async fn config_set(&self, key: String, value: serde_json::Value) -> Result<serde_json::Value> {
        self.config_handler.set(&key, value)
    }

    async fn call_ext(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        match self
            .method_handlers
            .iter()
            .find(|(p, _)| method.starts_with(p.as_str()))
        {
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
}
