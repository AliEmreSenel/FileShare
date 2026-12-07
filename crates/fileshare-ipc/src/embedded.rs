//! In-process [`Backend`] implementation wrapping `fileshare_core::engine::Node`.

use crate::{
    backend::Backend,
    error::{IpcError, Result},
    protocol::{CodeCreateResult, PeersUpdateParams, StatusResult},
    qr::{format_code_qr, format_peer_qr, parse_qr_uri, ParsedQr},
};
use async_trait::async_trait;
use fileshare_core::{
    crypto::PakeCode,
    discovery::{Discovery, DiscoverySet, PeerRecord},
    engine::{AcceptOptions, Event, Node, SendOptions, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::PeerEntry,
    transport::Address,
};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::sync::broadcast;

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

/// [`Backend`] backed directly by an in-process [`Node`].
pub struct EmbeddedBackend {
    node: Node,
    discovery: RwLock<DiscoverySet>,
    config_handler: Arc<dyn ConfigHandler>,
    shutdown_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    version: String,
}

impl EmbeddedBackend {
    pub fn new(node: Node) -> Self {
        let config_handler = Arc::new(DefaultConfigHandler { node: node.clone() });
        Self {
            node,
            discovery: RwLock::new(DiscoverySet::default()),
            config_handler,
            shutdown_hook: None,
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    pub fn with_discovery(self, discovery: DiscoverySet) -> Self {
        *self.discovery.write().unwrap() = discovery;
        self
    }

    pub fn add_discovery(&self, d: Arc<dyn Discovery>) {
        self.node.add_discovery(d.clone());
        self.discovery.write().unwrap().add(d);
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
        let set = self.discovery.read().unwrap().clone();
        if trimmed.contains('@') || trimmed.contains(':') {
            let recs = set.resolve_handle(trimmed).await;
            if let Some(rec) = recs.into_iter().next() {
                let peer = rec.peer;
                self.node.add_peer_record(&rec);
                return Ok(peer);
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
        let recs = set.resolve_handle(trimmed).await;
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
            name: self.node.config().display_name.clone(),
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
        Ok(self.node.subscribe())
    }

    async fn transfers_list(&self) -> Result<Vec<TransferSummary>> {
        Ok(self.node.transfers())
    }

    async fn transfers_get(&self, id: TransferId) -> Result<TransferSummary> {
        self.node
            .transfer(&id)
            .ok_or_else(|| IpcError::NotFound(format!("transfer {id} not found")))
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
        self.node.accept(id, AcceptOptions { files, dest_dir })?;
        Ok(())
    }

    async fn reject(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        self.node
            .reject(id, reason.unwrap_or_else(|| "rejected by user".into()))?;
        Ok(())
    }

    async fn pause(&self, id: TransferId) -> Result<()> {
        self.node.pause(id)?;
        Ok(())
    }

    async fn resume(&self, id: TransferId) -> Result<()> {
        self.node.resume(id)?;
        Ok(())
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        self.node.retry(id)?;
        Ok(())
    }

    async fn cancel(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        self.node
            .cancel(id, reason.unwrap_or_else(|| "cancelled by user".into()))?;
        Ok(())
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        self.node.remove(id)?;
        Ok(())
    }

    async fn peers_list(&self) -> Result<Vec<PeerEntry>> {
        Ok(self.node.peers())
    }

    async fn peers_update(&self, params: PeersUpdateParams) -> Result<()> {
        self.node.set_peer(params.peer, |e| {
            if let Some(name) = params.name {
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
        let set = self.discovery.read().unwrap().clone();
        Ok(set.nearby().await)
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
        let name = self.node.config().display_name.as_deref();
        Ok(format_peer_qr(&peer, &addrs, name))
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

    async fn shutdown(&self) -> Result<()> {
        self.node.shutdown();
        if let Some(hook) = &self.shutdown_hook {
            hook();
        }
        Ok(())
    }
}
