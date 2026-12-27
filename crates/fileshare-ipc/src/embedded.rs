//! In-process [`Backend`] implementation wrapping `fileshare_core::engine::Node`.

use crate::{
    backend::Backend,
    error::{IpcError, Result},
    protocol::{CodeCreateResult, PeersUpdateParams, QrImportParams, SendParams, StatusResult},
    qr::{format_code_qr, format_peer_qr, parse_qr_uri, ParsedQr},
};
use async_trait::async_trait;
use fileshare_core::{
    crypto::PakeCode,
    discovery::{Discovery, DiscoverySet, PeerRecord},
    engine::{AcceptOptions, Event, Node, SendOptions, TransferMap, TransferSummary},
    id::PeerId,
    manifest::{without_mark, TransferId},
    store::PeerEntry,
    transport::Address,
    Error as CoreError,
};
use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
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
    /// Those of the identities that run, without the default one, and what each
    /// is called.
    fn nodes(&self) -> Vec<(String, Node)>;
    /// The one that is `who`, or the default one.
    async fn node_as(&self, who: Option<&str>) -> Result<Node>;
    fn transfers_list(&self) -> Vec<TransferSummary> {
        let all = self.nodes().into_iter();
        all.flat_map(|(_, n)| n.transfers()).collect()
    }
    fn connected(&self) -> Vec<PeerId> {
        let all = self.nodes().into_iter();
        all.flat_map(|(_, n)| n.connected()).collect()
    }
    /// The node holding transfer `id`, if it is one of these identities'.
    fn owner_node(&self, id: TransferId) -> Option<Node> {
        let mut all = self.nodes().into_iter().map(|(_, n)| n);
        all.find(|n| n.transfer(&id).is_some())
    }
}

/// [`Backend`] backed directly by an in-process [`Node`].
/// Who's who, as the user has it.
#[async_trait]
pub trait Who: Send + Sync + 'static {
    /// What the user knows them as who are there: at a device's key, or a
    /// module's address. Or what to show someone as who isn't known, and `calls`
    /// themselves like someone who is.
    fn name(&self, at: &str, calls: Option<&str>) -> Option<String>;
    /// Before names are asked for: something about them may have changed.
    async fn look_again(&self);
    /// How to reach the one with this name.
    async fn way_to(&self, name: &str) -> Result<Option<String>>;
    /// The user removed this one: it's nobody they know.
    fn forget(&self, way: &str) -> Result<()>;
}

/// A slot for that, which is there when everything else is.
#[derive(Clone, Default)]
struct Names(Arc<OnceLock<Arc<dyn Who>>>);

impl Names {
    /// Show a transfer as with whom the user knows.
    fn put(&self, t: &mut TransferSummary) {
        let at = match t.peer_fingerprint.contains("://") {
            true => t.peer_fingerprint.clone(),
            false => t.peer.to_string(),
        };
        let calls = t.peer_name.as_deref();
        if let Some(name) = self.0.get().and_then(|who| who.name(&at, calls)) {
            t.peer_name = Some(name);
        }
    }

    async fn look_again(&self) {
        if let Some(who) = self.0.get() {
            who.look_again().await;
        }
    }
}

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
    folder: Option<PathBuf>,
    names: Names,
    /// Those checked before a link was opened that is being used right now.
    linking: Mutex<Option<HashSet<PeerId>>>,
}

impl Drop for EmbeddedBackend {
    fn drop(&mut self) {
        let _ = self.bridge_stop_tx.send(true);
    }
}

/// See [`EmbeddedBackend::holder`].
enum Holder<'a> {
    Node(Node),
    Bridge(&'a Arc<dyn TransferBridge>),
}

impl EmbeddedBackend {
    /// Its own code or card, say: a device is no contact of itself.
    fn not_me(&self, peer: &PeerId) -> Result<()> {
        if *peer != self.node.peer_id() {
            return Ok(());
        }
        self.node.remove_peer(peer)?;
        Err(IpcError::InvalidParams(
            "That's this device itself: use the code on the other one.".into(),
        ))
    }

    /// Who holds transfer `id`. Its number may have been the sender's choice,
    /// so another transfer elsewhere can have the same. Whose is shown and
    /// whose the user's answer reaches must then be the same one, so
    /// everything asks in this order: ourselves, our other identities, the
    /// bridges.
    fn holder(&self, id: TransferId) -> Holder<'_> {
        if self.node.transfer(&id).is_none() {
            let others = self.identity_backend.as_ref();
            if let Some(node) = others.and_then(|idb| idb.owner_node(id)) {
                return Holder::Node(node);
            }
            if let Some(bridge) = self.bridges.iter().find(|b| b.owns(id)) {
                return Holder::Bridge(bridge);
            }
        }
        Holder::Node(self.node.clone())
    }

    /// Contacts are the user's, not one identity's: they're all kept here, but
    /// someone may have met only another one so far, and that's whom they know.
    fn met_elsewhere(&self) -> Vec<(String, PeerEntry)> {
        let mut seen: HashSet<_> = self.node.peers().into_iter().map(|p| p.peer).collect();
        let others = self.identity_backend.iter().flat_map(|all| all.nodes());
        let theirs = others.flat_map(|(who, node)| {
            let theirs = node.peers().into_iter();
            theirs.map(move |p| (who.clone(), p))
        });
        theirs.filter(|(_, p)| seen.insert(p.peer)).collect()
    }

    /// The user decides something about them, so they're to be kept here.
    fn keep(&self, peer: PeerId) -> Result<()> {
        let mut others = self.met_elsewhere().into_iter();
        if let Some((who, mut they)) = others.find(|(_, p)| p.peer == Some(peer)) {
            they.preferred_identity = Some(who);
            self.node.set_peer(peer, |e| *e = they)?;
        }
        Ok(())
    }

    /// The identity that is `who`, or the default one.
    async fn node_as(&self, who: Option<&str>) -> Result<Node> {
        match (&self.identity_backend, who) {
            (Some(all), who) => all.node_as(who).await,
            (None, None | Some("default")) => Ok(self.node.clone()),
            (None, Some(who)) => Err(IpcError::InvalidParams(format!(
                "multi-identity routing unavailable for {who:?}"
            ))),
        }
    }

    /// Whom the user wants to be for someone, as they said now or before.
    async fn node_for(&self, from: Option<&str>, peer: PeerId) -> Result<Node> {
        let from = from.map(str::trim).filter(|s| !s.is_empty());
        let they = self.known().into_iter().find(|p| p.peer == Some(peer));
        let usual = they.as_ref().and_then(|p| p.preferred_identity.as_deref());
        let node = self.node_as(from.or(usual)).await?;
        self.keep(peer)?;
        if node.peer_id() != self.node.peer_id() {
            // They may never have met this one.
            if let Some(they) = &they {
                node.add_peer_record(&PeerRecord {
                    peer,
                    seq: 0,
                    expires_at: u64::MAX,
                    name: they.name.clone(),
                    handle: they.handle.clone(),
                    addresses: they.addresses.clone(),
                });
            }
            let mut all = self.node.peers().into_iter();
            let here = all.find(|p| p.peer == Some(peer));
            node.follow_contact(peer, here)?;
        }
        Ok(node)
    }

    /// The node holding `id`, for what bridges don't do.
    fn node_of(&self, id: TransferId, what: &str) -> Result<Node> {
        match self.holder(id) {
            Holder::Node(node) => Ok(node),
            Holder::Bridge(b) => Err(not_for(b.name(), what)),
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
            folder: None,
            names: Names::default(),
            linking: Mutex::default(),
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
        // Of another transfer, which is the one shown (see `holder`).
        hidden: impl Fn(TransferId) -> bool + Send + 'static,
        names: Names,
    ) {
        handle.spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    ev = Event::next(&mut rx) => match ev {
                        Some(ev) if ev.transfer().is_some_and(&hidden) => {}
                        Some(mut ev) => {
                            if let Some(t) = ev.summary() {
                                names.look_again().await;
                                names.put(t);
                            }
                            let _ = tx.send(ev);
                        }
                        None => break,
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
                |_| false,
                self.names.clone(),
            );
        }
        let started = self
            .bridges_forwarded
            .swap(self.bridges.len(), Ordering::AcqRel);
        for (i, bridge) in self.bridges.iter().enumerate().skip(started) {
            let node = self.node.clone();
            let others = self.identity_backend.clone();
            let before = self.bridges[..i].to_vec();
            Self::spawn_forwarder(
                &handle,
                bridge.subscribe(),
                self.merged_events.clone(),
                self.bridge_stop_tx.subscribe(),
                move |id| {
                    node.transfer(&id).is_some()
                        || others.as_ref().is_some_and(|o| o.owner_node(id).is_some())
                        || before.iter().any(|b| b.owns(id))
                },
                self.names.clone(),
            );
        }
        if let Some(ref idb) = self.identity_backend {
            if !self.identity_bridge_started.swap(true, Ordering::AcqRel) {
                Self::spawn_forwarder(
                    &handle,
                    idb.subscribe(),
                    self.merged_events.clone(),
                    self.bridge_stop_tx.subscribe(),
                    {
                        let node = self.node.clone();
                        move |id| node.transfer(&id).is_some()
                    },
                    self.names.clone(),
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

    pub fn with_who(self, who: Arc<dyn Who>) -> Self {
        let _ = self.names.0.set(who);
        self
    }

    /// See [`StatusResult::folder`].
    pub fn with_folder(mut self, folder: PathBuf) -> Self {
        self.folder = Some(folder);
        self
    }

    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    pub fn node(&self) -> &Node {
        &self.node
    }

    /// Who that is. With a code, `from` is who they'll know: that one is given
    /// as well.
    async fn resolve_target(&self, to: &str, from: Option<&str>) -> Result<(PeerId, Option<Node>)> {
        let trimmed = to.trim();
        if trimmed.is_empty() {
            return Err(IpcError::InvalidParams("empty target".into()));
        }

        // 1. Direct PeerId.
        if let Ok(peer) = trimmed.parse::<PeerId>() {
            return Ok((peer, None));
        }

        // 2. QR / fileshare URI.
        if trimmed.starts_with("fileshare://") {
            return self.open_link(trimmed, from).await;
        }

        // 3. Someone the user knows.
        if let Some(peer) = known_as(&self.shown(), trimmed)? {
            return Ok((peer, None));
        }

        // 4. Handle resolution via discovery if it looks like a handle (`@` or `:`).
        if trimmed.contains('@') || trimmed.contains(':') {
            let recs = self.node.resolve_handle(trimmed).await;
            if let Some(rec) = recs.into_iter().next() {
                return Ok((rec.peer, None));
            }
        }

        // 5. PAKE transfer code (e.g. `4721-violet-otter-tango`).
        if let Ok(code) = PakeCode::parse(trimmed) {
            let (peer, node) = self.pair(&code, &[], from).await?;
            return Ok((peer, Some(node)));
        }

        // 6. Fallback handle lookup for bare handles.
        let recs = self.node.resolve_handle(trimmed).await;
        if let Some(rec) = recs.into_iter().next() {
            let peer = rec.peer;
            self.node.add_peer_record(&rec);
            return Ok((peer, None));
        }

        Err(IpcError::NotFound(format!(
            "cannot resolve peer, handle, or code {trimmed:?}"
        )))
    }

    /// Everyone any of the user's identities knows of, and what they call themselves.
    fn known(&self) -> Vec<PeerEntry> {
        let mut all = self.node.peers();
        all.extend(self.met_elsewhere().into_iter().map(|(who, mut they)| {
            they.preferred_identity = Some(who);
            they
        }));
        all
    }

    /// The same, as they're shown to the user.
    fn shown(&self) -> Vec<PeerEntry> {
        let mut all = self.known();
        for p in &mut all {
            p.added = Some(!p.is_stranger());
            if let Some(peer) = p.peer.filter(|_| !p.nickname) {
                p.name = (p.name.take()).and_then(|name| self.node.name_for(&peer, &name));
            }
        }
        all
    }

    /// Whose link that is which the user opened. On a page or in a chat anyone
    /// can have put it there: only the safety words tell whether it's theirs.
    async fn open_link(&self, uri: &str, from: Option<&str>) -> Result<(PeerId, Option<Node>)> {
        if let ParsedQr::Peer { .. } = parse_qr_uri(uri)? {
            return self.import(uri, None, false).await;
        }
        let checked = self.known().into_iter().filter(|p| p.verified);
        let checked: HashSet<_> = checked.filter_map(|p| p.peer).collect();
        *self.linking.lock().unwrap() = Some(checked.clone());
        let who = self.import(uri, from, true).await.and_then(|who| {
            if !checked.contains(&who.0) {
                self.node.set_peer(who.0, |e| e.verified = false)?;
            }
            Ok(who)
        });
        *self.linking.lock().unwrap() = None;
        who
    }

    /// Whose card or code this is. If it's a code, also which identity (`from`,
    /// or the default one) used it: that's whom they know from now on. A card only
    /// says who someone is if it was `scanned` from their screen.
    async fn import(
        &self,
        uri: &str,
        from: Option<&str>,
        scanned: bool,
    ) -> Result<(PeerId, Option<Node>)> {
        match parse_qr_uri(uri)? {
            ParsedQr::Peer {
                peer,
                addresses,
                name,
            } => {
                self.not_me(&peer)?;
                self.node.add_peer_record(&PeerRecord {
                    peer,
                    seq: 0,
                    expires_at: u64::MAX,
                    name,
                    handle: None,
                    addresses,
                });
                self.node.set_peer(peer, |e| e.verified |= scanned)?;
                Ok((peer, None))
            }
            ParsedQr::Code { code, addresses } => {
                let (peer, node) = self.pair(&code, &addresses, from).await?;
                Ok((peer, Some(node)))
            }
        }
    }

    /// Use a code as this identity. Who gave it is everyone's contact then.
    async fn pair(
        &self,
        code: &PakeCode,
        addresses: &[Address],
        from: Option<&str>,
    ) -> Result<(PeerId, Node)> {
        let from = from.map(str::trim).filter(|s| !s.is_empty());
        let node = self.node_as(from).await?;
        let peer = node.pair_with_code(code, addresses).await?;
        self.not_me(&peer)?;
        self.keep(peer)?;
        let they = node.peers().into_iter().find(|p| p.peer == Some(peer));
        if they.is_some_and(|p| p.verified) {
            self.node.set_peer(peer, |e| e.verified = true)?;
        }
        Ok((peer, node))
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
            folder: self.folder.clone(),
            metered: self.node.is_metered(),
            pause_on_metered: self.node.pause_on_metered(),
            limits: self.node.rate_limits(),
            connected: match &self.identity_backend {
                Some(others) => [self.node.connected(), others.connected()].concat(),
                None => self.node.connected(),
            },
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
        match self.holder(id) {
            Holder::Node(_) => true,
            Holder::Bridge(b) => b.pauses(id),
        }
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
        self.names.look_again().await;
        list.iter_mut().for_each(|t| self.names.put(t));
        Ok(list)
    }

    async fn transfers_map(&self, id: TransferId) -> Result<TransferMap> {
        Ok(match self.holder(id) {
            Holder::Node(node) => node.transfer_map(&id).unwrap_or_default(),
            Holder::Bridge(_) => TransferMap::default(),
        })
    }

    async fn transfers_get(&self, id: TransferId) -> Result<TransferSummary> {
        let mut t = match self.holder(id) {
            Holder::Node(node) => node
                .transfer(&id)
                .ok_or_else(|| IpcError::NotFound("This transfer isn't there any more.".into()))?,
            Holder::Bridge(bridge) => bridge.get(id).await?,
        };
        self.names.look_again().await;
        self.names.put(&mut t);
        Ok(t)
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
        let itself = p.to.parse::<PeerId>().is_ok() || p.to.contains("://");
        if let Some(who) = self.names.0.get().filter(|_| !itself) {
            // Nobody else can have a handle, and anyone can have a name.
            let handle = |e: &PeerEntry| e.handle.as_ref() == Some(&p.to) && !e.is_stranger();
            if !self.known().iter().any(handle) {
                p.to = who.way_to(&p.to).await?.unwrap_or(p.to);
            }
        }
        if let Some(bridge) = self.bridges.iter().find(|b| b.handles(&p.to)) {
            return bridge.send_as(p).await;
        }
        let SendParams {
            to,
            paths,
            message,
            from_identity,
            modules,
            share,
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
        let from = from_identity.as_deref();
        let (peer, used) = self.resolve_target(&to, from).await?;
        let node = match used {
            // Who used the code is who sends.
            Some(node) => node,
            None => self.node_for(from, peer).await?,
        };
        let opts = SendOptions {
            message,
            modules,
            share,
        };
        // Returns once the transfer exists; it shows as preparing (with
        // progress) while its files are hashed.
        Ok(node.start_send(peer, paths, opts).await?)
    }

    async fn accept(
        &self,
        id: TransferId,
        files: Option<Vec<u32>>,
        dest_dir: Option<PathBuf>,
    ) -> Result<()> {
        let bridge = match self.holder(id) {
            Holder::Node(node) => {
                node.accept(id, AcceptOptions { files, dest_dir })?;
                // They're a contact now, whoever of the user's identities they met.
                let t = node.transfer(&id).filter(|t| t.shared.is_none());
                return t.map_or(Ok(()), |t| self.keep(t.peer));
            }
            Holder::Bridge(bridge) => bridge,
        };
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
        bridge.accept(id, dest_dir).await
    }

    async fn reject(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        let why = reason.unwrap_or_else(|| "rejected by user".into());
        match self.holder(id) {
            Holder::Node(node) => Ok(node.reject(id, why)?),
            Holder::Bridge(bridge) => bridge.reject(id).await,
        }
    }

    async fn pause(&self, id: TransferId) -> Result<()> {
        match self.holder(id) {
            Holder::Node(node) => Ok(node.pause(id)?),
            Holder::Bridge(bridge) => bridge.pause(id).await,
        }
    }

    async fn resume(&self, id: TransferId) -> Result<()> {
        match self.holder(id) {
            Holder::Node(node) => Ok(node.resume(id)?),
            Holder::Bridge(bridge) => bridge.resume(id).await,
        }
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        match self.holder(id) {
            Holder::Node(node) => Ok(node.try_again(id).await.map(|_| ())?),
            Holder::Bridge(bridge) => bridge.retry(id).await,
        }
    }

    async fn cancel(&self, id: TransferId, reason: Option<String>) -> Result<()> {
        let why = reason.unwrap_or_else(|| "cancelled by user".into());
        match self.holder(id) {
            Holder::Node(node) => Ok(node.cancel(id, why)?),
            Holder::Bridge(bridge) => bridge.cancel(id).await,
        }
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        match self.holder(id) {
            Holder::Node(node) => Ok(node.remove(id)?),
            Holder::Bridge(bridge) => bridge.remove(id).await,
        }
    }

    async fn peers_list(&self) -> Result<Vec<PeerEntry>> {
        let mut all = self.shown();
        if let Some(checked) = &*self.linking.lock().unwrap() {
            for p in &mut all {
                p.verified &= p.peer.is_some_and(|p| checked.contains(&p));
            }
        }
        Ok(all)
    }

    async fn peers_remove(&self, peer: PeerId) -> Result<()> {
        if let Some(who) = self.names.0.get() {
            who.forget(&peer.to_string())?;
        }
        let mut known = self.node.remove_peer(&peer)?;
        for (_, node) in self.identity_backend.iter().flat_map(|all| all.nodes()) {
            known |= node.remove_peer(&peer)?;
        }
        if !known {
            return Err(IpcError::NotFound(format!(
                "no contact {}",
                peer.fingerprint()
            )));
        }
        Ok(())
    }

    async fn peers_block(&self, peer: PeerId, blocked: bool) -> Result<()> {
        self.keep(peer)?;
        Ok(self.node.block_peer(peer, blocked)?)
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
        let (peer, limits) = (params.peer, params.limits.take());
        self.keep(peer)?;
        self.node.set_peer(params.peer, |e| {
            if let Some(name) = params.name {
                e.nickname = !name.is_empty();
                e.name = if name.is_empty() { None } else { Some(name) };
            }
            if let Some(verified) = params.verified {
                e.verified = verified;
                // Distrusting a device also stops accepting its files unasked,
                // whoever says that it's theirs.
                if !verified {
                    e.set_accepts(false);
                }
            }
            let auto_accept = params.auto_accept.filter(|on| e.verified || !on);
            if let Some(auto_accept) = auto_accept {
                e.set_accepts(auto_accept);
            }
            e.asks = params.asks.unwrap_or(e.asks);
            if let Some(dest_dir) = params.dest_dir {
                e.dest_dir = dest_dir;
            }
            if let Some(preferred_identity) = params.preferred_identity {
                e.preferred_identity = preferred_identity
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            }
        })?;
        if let Some(limits) = limits {
            let clean = |l: Option<u64>| l.filter(|&l| l > 0);
            let limits = fileshare_core::store::RateLimits {
                upload: clean(limits.upload),
                download: clean(limits.download),
            };
            self.node.set_peer_rate_limits(peer, limits)?;
        }
        Ok(())
    }

    async fn transfers_set_limit(&self, id: TransferId, limit: Option<u64>) -> Result<()> {
        Ok(self
            .node_of(id, "speed limits")?
            .set_transfer_rate_limit(id, limit)?)
    }

    async fn transfers_set_priority(
        &self,
        id: TransferId,
        files: Vec<u32>,
        priority: fileshare_core::store::FilePriority,
    ) -> Result<()> {
        Ok(self
            .node_of(id, "file priorities")?
            .set_file_priority(id, &files, priority)?)
    }

    async fn transfers_allow_metered(&self, id: TransferId, allow: bool) -> Result<()> {
        Ok(self
            .node_of(id, "mobile data settings")?
            .set_allow_metered(id, allow)?)
    }

    async fn peers_add(
        &self,
        peer: PeerId,
        addresses: Vec<Address>,
        name: Option<String>,
    ) -> Result<()> {
        self.not_me(&peer)?;
        // It may be what they were shown as.
        let plain = |n: String| match without_mark(&n, &peer) {
            Some(plain) => plain.to_string(),
            None => n,
        };
        self.node.add_peer_record(&PeerRecord {
            peer,
            seq: 0,
            expires_at: u64::MAX,
            name: name.map(plain),
            handle: None,
            addresses,
        });
        Ok(self.node.set_peer(peer, |_| {})?)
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
            return Ok(self.open_link(trimmed, None).await?.0);
        }
        let parsed = PakeCode::parse(trimmed)?;
        Ok(self.pair(&parsed, &[], None).await?.0)
    }

    async fn qr_mine(&self) -> Result<String> {
        let peer = self.node.peer_id();
        let addrs = self.node.listen_addresses();
        let name = self.node.display_name();
        Ok(format_peer_qr(&peer, &addrs, name.as_deref()))
    }

    async fn qr_import(&self, uri: String) -> Result<PeerId> {
        Ok(self.import(&uri, None, true).await?.0)
    }

    async fn config_get(&self, key: Option<String>) -> Result<serde_json::Value> {
        self.config_handler.get(key.as_deref())
    }

    async fn config_set(&self, key: String, value: serde_json::Value) -> Result<serde_json::Value> {
        self.config_handler.set(&key, value)
    }

    async fn call_ext(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value> {
        if method == crate::protocol::methods::LINK_OPEN {
            let QrImportParams { uri } = serde_json::from_value(params)?;
            let (peer, _) = self.open_link(&uri, None).await?;
            return Ok(serde_json::json!({ "peer": peer }));
        }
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

/// Who of these the user means by a handle or a name. Strangers call
/// themselves what they like, so it's never one of them.
pub fn known_as<'a>(peers: &'a [PeerEntry], called: &str) -> Result<Option<PeerId>> {
    let known = |by: &dyn Fn(&'a PeerEntry) -> Option<&'a str>| {
        let known = peers.iter().filter(|p| !p.is_stranger());
        let mut known: Vec<_> = known.filter(|p| by(p) == Some(called)).collect();
        if known.iter().any(|p| p.verified) {
            known.retain(|p| p.verified);
        }
        known
    };
    let plain = |p: &'a PeerEntry| without_mark(p.name.as_deref()?, p.peer.as_ref()?);
    let mut found = known(&|p| p.handle.as_deref());
    if found.is_empty() {
        found = known(&|p| p.name.as_deref());
    }
    if found.is_empty() {
        found = known(&plain);
    }
    match (found.pop(), found.is_empty()) {
        (Some(_), false) => Err(IpcError::InvalidParams(format!(
            "multiple peers share name {called:?}; specify peer id"
        ))),
        (one, _) => Ok(one.and_then(|p| p.peer)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{
        engine::{NodeBuilder, NodeConfig},
        Identity,
    };
    use std::{path::Path, sync::Mutex};

    /// Anyone nearby can call themselves Ann, before or after I know one.
    #[test]
    fn a_name_is_never_a_strangers() {
        let peer = || Identity::generate().peer_id();
        let ann = |peer, verified, added| PeerEntry {
            peer: Some(peer),
            name: Some("Ann".into()),
            handle: Some("ann".into()),
            verified,
            added: Some(added),
            last_seen: 1,
            ..PeerEntry::default()
        };
        let (stranger, mine, added) = (peer(), peer(), peer());
        let mut peers = vec![ann(stranger, false, false)];
        assert_eq!(known_as(&peers, "Ann").unwrap(), None);
        assert_eq!(known_as(&peers, "ann").unwrap(), None);
        peers.push(ann(added, false, true));
        assert_eq!(known_as(&peers, "Ann").unwrap(), Some(added));
        peers.push(ann(mine, true, false));
        for called in ["Ann", "ann"] {
            assert_eq!(known_as(&peers, called).unwrap(), Some(mine));
        }
        peers.push(ann(peer(), true, true));
        assert!(known_as(&peers, "Ann").is_err());
        assert_eq!(known_as(&peers, "Bob").unwrap(), None);
    }

    async fn node(dir: &Path) -> Node {
        let cfg = NodeConfig::new(dir.join("state"), dir.join("downloads"));
        let node = NodeBuilder::new(Identity::from_seed([7; 32]), cfg);
        node.start().await.unwrap()
    }

    struct Other(Option<Node>, broadcast::Sender<Event>);

    #[async_trait]
    impl IdentityBackend for Other {
        fn subscribe(&self) -> broadcast::Receiver<Event> {
            self.1.subscribe()
        }
        fn nodes(&self) -> Vec<(String, Node)> {
            self.0.iter().map(|n| ("other".into(), n.clone())).collect()
        }
        async fn node_as(&self, _: Option<&str>) -> Result<Node> {
            Ok(self.0.clone().unwrap())
        }
    }

    /// Has at most one transfer, and notes what it's told to do.
    struct Fake(
        Option<TransferSummary>,
        broadcast::Sender<Event>,
        Mutex<Vec<&'static str>>,
    );

    impl Fake {
        fn told(&self, what: &'static str) -> Result<()> {
            self.2.lock().unwrap().push(what);
            Ok(())
        }
    }

    #[async_trait]
    impl TransferBridge for Fake {
        fn name(&self) -> &'static str {
            "Fake"
        }
        fn handles(&self, _: &str) -> bool {
            false
        }
        fn owns(&self, id: TransferId) -> bool {
            self.0.as_ref().is_some_and(|t| t.id == id)
        }
        fn subscribe(&self) -> broadcast::Receiver<Event> {
            self.1.subscribe()
        }
        async fn list(&self) -> Result<Vec<TransferSummary>> {
            Ok(self.0.iter().cloned().collect())
        }
        async fn get(&self, _: TransferId) -> Result<TransferSummary> {
            Ok(self.0.clone().unwrap())
        }
        async fn send(&self, _: String, _: Vec<PathBuf>) -> Result<TransferId> {
            Err(IpcError::Closed)
        }
        async fn accept(&self, _: TransferId, _: Option<PathBuf>) -> Result<()> {
            self.told("accept")
        }
        async fn reject(&self, _: TransferId) -> Result<()> {
            self.told("reject")
        }
        async fn cancel(&self, _: TransferId) -> Result<()> {
            self.told("cancel")
        }
        async fn remove(&self, _: TransferId) -> Result<()> {
            self.told("remove")
        }
        async fn pause(&self, _: TransferId) -> Result<()> {
            self.told("pause")
        }
        async fn resume(&self, _: TransferId) -> Result<()> {
            self.told("resume")
        }
        async fn retry(&self, _: TransferId) -> Result<()> {
            self.told("retry")
        }
    }

    /// Ideally the user's answer reaches the transfer they were looking at,
    /// and only that one. Its number is no proof: the sender may choose it. So
    /// for every way the same number can be in use, by us, another identity
    /// and two kinds of modules: one is shown, in the list, by itself and in
    /// what's told as it happens, and all the user does is done to that one.
    #[tokio::test]
    async fn the_answer_reaches_the_one_shown() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "x").unwrap();
        // The same transfer twice: a copy of a node's state.
        let first = node(&dir.path().join("first")).await;
        let friend = Identity::generate().peer_id();
        let id = first
            .start_send(friend, vec![file], SendOptions::default())
            .await
            .unwrap();
        while first.transfer_map(&id).is_none() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let shown = first.transfer(&id).unwrap();
        first.shutdown();

        for who in 0..16 {
            let has = |n: usize| who & (1 << n) != 0;
            let dir = dir.path().join(who.to_string());
            let mut nodes = Vec::new();
            for (n, name) in ["ours", "another"].into_iter().enumerate() {
                let home = dir.join(name);
                std::fs::create_dir_all(&home).unwrap();
                if has(n) {
                    let from = dir.parent().unwrap().join("first/state");
                    copy(&from, &home.join("state"));
                }
                nodes.push(node(&home).await);
            }
            let says = |by: &str| TransferSummary {
                as_of: 0,
                message: Some(by.into()),
                ..shown.clone()
            };
            let fakes = [(2, "one"), (3, "two")].map(|(n, by)| {
                let its = has(n).then(|| says(by));
                Arc::new(Fake(its, broadcast::channel(16).0, Mutex::default()))
            });
            let others = Arc::new(Other(Some(nodes[1].clone()), broadcast::channel(16).0));
            let b = EmbeddedBackend::new(nodes[0].clone())
                .with_identity_backend(others.clone())
                .with_transfer_bridge(fakes[0].clone())
                .with_transfer_bridge(fakes[1].clone());
            let mut heard = b.subscribe().await.unwrap();

            let ideal = (0..4).find(|n| has(*n));
            let list = b.transfers_list().await.unwrap();
            assert_eq!(list.len(), usize::from(ideal.is_some()), "{who}");
            let by = list.first().map(|t| t.message.clone());
            let one = b.transfers_get(id).await.ok().map(|t| t.message);
            assert_eq!(one, by, "{who}");

            // Each tells of its own, then of something else: only what's
            // shown comes through.
            for (n, tx) in [&others.1, &fakes[0].1, &fakes[1].1]
                .into_iter()
                .enumerate()
            {
                let other = TransferId::random();
                for id in has(n + 1).then_some(id).into_iter().chain([other]) {
                    let _ = tx.send(Event::Progress {
                        id,
                        bytes_done: n as u64 + 1,
                        bytes_total: 9,
                    });
                }
            }
            let (mut came, mut rest) = (Vec::new(), 3);
            while rest > 0 {
                match heard.recv().await.unwrap() {
                    Event::Progress {
                        id: i, bytes_done, ..
                    } if i == id => came.push(bytes_done),
                    Event::Progress { .. } => rest -= 1,
                    _ => {}
                }
            }
            let told = ideal.filter(|n| *n > 0).map(|n| n as u64);
            assert_eq!(came, Vec::from_iter(told), "{who}");

            let _ = b.pause(id).await;
            let _ = b.resume(id).await;
            let _ = b.accept(id, None, None).await;
            let _ = b.reject(id, None).await;
            let _ = b.retry(id).await;
            let _ = b.cancel(id, None).await;
            for (n, node) in nodes.iter().enumerate() {
                let ended = node.transfer(&id).map(|t| t.status.is_terminal());
                assert_eq!(ended, has(n).then_some(ideal == Some(n)), "{who} {n}");
            }
            let _ = b.remove(id).await;
            for (n, node) in nodes.iter().enumerate() {
                let stays = has(n) && ideal != Some(n);
                assert_eq!(node.transfer(&id).is_some(), stays, "{who} {n}");
                node.shutdown();
            }
            for (n, fake) in fakes.iter().enumerate() {
                let all = "pause resume accept reject retry cancel remove";
                let told = fake.2.lock().unwrap().join(" ");
                let ideal = if ideal == Some(n + 2) { all } else { "" };
                assert_eq!(told, ideal, "{who} {n}");
            }
        }
    }

    /// Wherever on the way there was no more room for events, who hears them is
    /// told so, and hears those that come after that.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn who_is_too_slow_for_the_events_is_told_so() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let dir = tempfile::tempdir().unwrap();
        let node = node(dir.path()).await;
        let fake = Arc::new(Fake(None, broadcast::channel(16).0, Mutex::default()));
        let b = EmbeddedBackend::new(node.clone()).with_transfer_bridge(fake.clone());
        let at = dir.path().join("sock");
        let endpoint = crate::Endpoint::unix(at.clone());
        let server = crate::IpcServer::bind(endpoint.clone(), Arc::new(b)).await;
        let (_stop, stopped) = watch::channel(false);
        tokio::spawn(server.unwrap().serve(stopped));
        let client = crate::IpcBackend::connect(endpoint).await.unwrap();
        let mut heard = client.subscribe().await.unwrap();
        // Another program, which doesn't read what it's told.
        let other = tokio::net::UnixStream::connect(&at).await.unwrap();
        let (from, mut to) = other.into_split();
        let mut from = BufReader::new(from).lines();
        let ask = r#"{"jsonrpc":"2.0","id":1,"method":"subscribe","params":{}}"#;
        to.write_all(format!("{ask}\n").as_bytes()).await.unwrap();
        assert!(from.next_line().await.unwrap().unwrap().contains("true"));

        let id = TransferId::random();
        let last = 40_000;
        for n in 1..=last {
            let _ = fake.1.send(Event::Progress {
                id,
                bytes_done: n,
                bytes_total: last,
            });
            // As fast as the first on the way can take them.
            if n % 16 == 0 {
                tokio::time::sleep(std::time::Duration::from_micros(50)).await;
            }
        }
        let mut raw = async || {
            let line = from.next_line().await.unwrap().unwrap();
            let said: serde_json::Value = serde_json::from_str(&line).unwrap();
            serde_json::from_value::<Event>(said["params"].clone()).unwrap()
        };
        let mut slow = async || Event::next(&mut heard).await.unwrap();
        for who in ["the other", "the client"] {
            let (mut came, mut missed) = (0, false);
            while came < last {
                let event = match who {
                    "the other" => raw().await,
                    _ => slow().await,
                };
                match event {
                    Event::Missed => missed = true,
                    Event::Progress { bytes_done, .. } => {
                        // No gap without a word.
                        assert!(bytes_done == came + 1 || missed, "{who}: {came}");
                        (came, missed) = (bytes_done, false);
                    }
                    _ => {}
                }
            }
        }
        node.shutdown();
    }

    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let to = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy(&e.path(), &to);
            } else {
                std::fs::copy(e.path(), to).unwrap();
            }
        }
    }
}
