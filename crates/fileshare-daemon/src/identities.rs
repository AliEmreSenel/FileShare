//! Multi-identity key storage, lazy secondary nodes, and `identities.*` IPC.
//!
//! Each identity has a human label, a unique URL-safe `slug`, and its own Ed25519
//! [`Identity`] keypair stored in `<state_dir>/identity.key` (for `"default"`)
//! or `<state_dir>/identities/<slug>.key` (and optionally the system keychain).
//!
//! Existing installs with a lone `identity.key` auto-migrate on startup into
//! `<state_dir>/identities.json` with slug `"default"`. Sending under a non-primary
//! identity lazily spins up a secondary [`Node`] bound to an ephemeral port so its
//! Noise static key matches that identity.

use crate::{
    config::{DaemonConfig, RelayServe},
    identity::{delete_identity_keychain, load_identity_named},
    module::Setup,
    modules,
};
use async_trait::async_trait;
use fileshare_core::{
    discovery::PeerRecord,
    engine::{AcceptOptions, Event, Node, NodeBuilder, SendOptions, TransferMap, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::{now_secs, write_atomic, PeerEntry},
    Identity,
};
use fileshare_ipc::{IdentityBackend, IpcError, MethodHandler, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};
use tokio::sync::{broadcast, watch, Mutex as AsyncMutex};

const IDENTITIES_FILE: &str = "identities.json";
const MAX_IDENTITIES: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub slug: String,
    pub label: String,
    pub peer_id: PeerId,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct IdentitiesFile {
    default: String,
    identities: Vec<IdentityRecord>,
}

pub fn validate_slug(raw: &str) -> std::result::Result<String, String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 32 {
        return Err("identity slug must be 1..=32 ASCII characters".into());
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("identity slug must start with an ASCII letter or digit".into());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
    {
        return Err("identity slug may contain only a-z, 0-9, '-', and '_'".into());
    }
    Ok(s)
}

fn slug_from_label(label: &str, existing: &[IdentityRecord]) -> String {
    let mut base = String::new();
    let mut last_dash = false;
    for ch in label.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            base.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !base.is_empty() {
            base.push('-');
            last_dash = true;
        }
        if base.len() >= 24 {
            break;
        }
    }
    while base.ends_with('-') {
        base.pop();
    }
    if base.is_empty() || !base.as_bytes()[0].is_ascii_alphanumeric() {
        base = "identity".to_string();
    }
    if !existing.iter().any(|r| r.slug == base) {
        return base;
    }
    for i in 2..=999 {
        let candidate = format!("{}-{}", &base[..base.len().min(26)], i);
        if !existing.iter().any(|r| r.slug == candidate) {
            return candidate;
        }
    }
    format!("id-{}", now_secs())
}

fn key_path_for(state_dir: &Path, slug: &str) -> PathBuf {
    if slug == "default" {
        state_dir.join("identity.key")
    } else {
        state_dir.join("identities").join(format!("{slug}.key"))
    }
}

fn keychain_account_for(slug: &str) -> String {
    if slug == "default" {
        "default".to_string()
    } else {
        format!("fileshare-identity-{slug}")
    }
}

fn save_identities_file(state_dir: &Path, file: &IdentitiesFile) -> std::io::Result<()> {
    let json = serde_json::to_vec_pretty(file)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    write_atomic(&state_dir.join(IDENTITIES_FILE), &json).map_err(std::io::Error::other)
}

/// Load (or initialize/migrate) all identities in `state_dir`, returning
/// `(Store, active_default_slug, active_default_identity)`.
pub fn load_default_identity_for_daemon(
    state_dir: &Path,
    keychain: bool,
) -> std::result::Result<
    (IdentityCatalog, String, Identity),
    Box<dyn std::error::Error + Send + Sync>,
> {
    std::fs::create_dir_all(state_dir)?;
    let path = state_dir.join(IDENTITIES_FILE);
    let mut keys = HashMap::new();
    let file = match std::fs::read(&path) {
        Ok(bytes) => {
            let mut parsed: IdentitiesFile = serde_json::from_slice(&bytes)?;
            if parsed.identities.is_empty() {
                let id =
                    load_identity_named(&key_path_for(state_dir, "default"), "default", keychain)?;
                parsed.default = "default".to_string();
                parsed.identities.push(IdentityRecord {
                    slug: "default".to_string(),
                    label: "Default".to_string(),
                    peer_id: id.peer_id(),
                    created_at: now_secs(),
                });
                keys.insert("default".to_string(), id);
                save_identities_file(state_dir, &parsed)?;
            } else {
                for rec in &mut parsed.identities {
                    let id = load_identity_named(
                        &key_path_for(state_dir, &rec.slug),
                        &keychain_account_for(&rec.slug),
                        keychain,
                    )?;
                    rec.peer_id = id.peer_id();
                    keys.insert(rec.slug.clone(), id);
                }
                if !parsed.identities.iter().any(|r| r.slug == parsed.default) {
                    parsed.default = parsed.identities[0].slug.clone();
                    save_identities_file(state_dir, &parsed)?;
                }
            }
            parsed
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let id = load_identity_named(&key_path_for(state_dir, "default"), "default", keychain)?;
            let parsed = IdentitiesFile {
                default: "default".to_string(),
                identities: vec![IdentityRecord {
                    slug: "default".to_string(),
                    label: "Default".to_string(),
                    peer_id: id.peer_id(),
                    created_at: now_secs(),
                }],
            };
            keys.insert("default".to_string(), id);
            save_identities_file(state_dir, &parsed)?;
            parsed
        }
        Err(e) => return Err(Box::new(e)),
    };

    let def_slug = file.default.clone();
    let def_id = keys
        .get(&def_slug)
        .cloned()
        .ok_or_else(|| "missing default identity key".to_string())?;
    Ok((
        IdentityCatalog {
            state_dir: state_dir.to_path_buf(),
            keychain,
            file,
            keys,
        },
        def_slug,
        def_id,
    ))
}

pub struct IdentityCatalog {
    state_dir: PathBuf,
    keychain: bool,
    file: IdentitiesFile,
    keys: HashMap<String, Identity>,
}

/// Manages local identities, lazy secondary `Node` instances, and `identities.*` IPC.
pub struct IdentityManager {
    state_dir: PathBuf,
    keychain: bool,
    primary_slug: String,
    primary_node: Node,
    cfg: Arc<RwLock<DaemonConfig>>,
    file: Mutex<IdentitiesFile>,
    keys: Mutex<HashMap<String, Identity>>,
    sec_lock: AsyncMutex<()>,
    secondary_nodes: Mutex<HashMap<String, Node>>,
    events: broadcast::Sender<Event>,
    shut: watch::Receiver<bool>,
}

impl IdentityManager {
    pub fn new(
        catalog: IdentityCatalog,
        primary_slug: String,
        primary_node: Node,
        cfg: Arc<RwLock<DaemonConfig>>,
        mut shut: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let (events, _) = broadcast::channel(1024);
        let mgr = Arc::new(Self {
            state_dir: catalog.state_dir,
            keychain: catalog.keychain,
            primary_slug,
            primary_node,
            cfg,
            file: Mutex::new(catalog.file),
            keys: Mutex::new(catalog.keys),
            sec_lock: AsyncMutex::new(()),
            secondary_nodes: Mutex::new(HashMap::new()),
            events,
            shut: shut.clone(),
        });
        let mgr_shut = mgr.clone();
        tokio::spawn(async move {
            let _ = shut.changed().await;
            let nodes: Vec<Node> = mgr_shut
                .secondary_nodes
                .lock()
                .unwrap()
                .values()
                .cloned()
                .collect();
            for n in nodes {
                n.shutdown();
            }
        });
        mgr
    }

    /// Start any non-primary identity nodes that already have persisted transfers
    /// so interrupted transfers can resume after daemon restart.
    pub async fn resume_secondary_transfers(self: &Arc<Self>) {
        let slugs: Vec<String> = {
            let g = self.file.lock().unwrap();
            g.identities
                .iter()
                .map(|r| r.slug.clone())
                .filter(|s| s != &self.primary_slug)
                .collect()
        };
        for slug in slugs {
            let tx_dir = self
                .state_dir
                .join("identities")
                .join(&slug)
                .join("state")
                .join("transfers");
            if let Ok(mut rd) = std::fs::read_dir(&tx_dir) {
                if rd.next().is_some() {
                    if let Err(e) = self.ensure_node(&slug).await {
                        tracing::warn!(%slug, "failed to resume secondary identity node: {e}");
                    }
                }
            }
        }
    }

    fn resolve_target_slug(
        &self,
        requested: Option<&str>,
    ) -> std::result::Result<String, IpcError> {
        let g = self.file.lock().unwrap();
        let raw = requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&g.default);
        if g.identities.iter().any(|r| r.slug == raw) {
            return Ok(raw.to_string());
        }
        // Also allow selecting by PeerId string or label for convenience.
        if let Some(rec) = g
            .identities
            .iter()
            .find(|r| r.peer_id.to_string() == raw || r.label.eq_ignore_ascii_case(raw))
        {
            return Ok(rec.slug.clone());
        }
        Err(IpcError::NotFound(format!("unknown identity {raw:?}")))
    }

    async fn ensure_node(&self, slug: &str) -> Result<Node> {
        if slug == self.primary_slug {
            return Ok(self.primary_node.clone());
        }
        {
            if let Some(n) = self.secondary_nodes.lock().unwrap().get(slug).cloned() {
                return Ok(n);
            }
        }
        let _guard = self.sec_lock.lock().await;
        if let Some(n) = self.secondary_nodes.lock().unwrap().get(slug).cloned() {
            return Ok(n);
        }
        let identity = self
            .keys
            .lock()
            .unwrap()
            .get(slug)
            .cloned()
            .ok_or_else(|| IpcError::NotFound(format!("unknown identity {slug:?}")))?;

        let mut sec_cfg = self.cfg.read().unwrap().clone();
        let sec_state = self.state_dir.join("identities").join(slug).join("state");
        std::fs::create_dir_all(&sec_state)?;
        sec_cfg.node.state_dir = Some(sec_state.clone());
        sec_cfg.transports.tcp_bind = "0.0.0.0:0".to_string();
        sec_cfg.transports.quic = false;
        sec_cfg.transports.webrtc = false;
        sec_cfg.discovery.lan = false;
        sec_cfg.discovery.kad = false;
        sec_cfg.discovery.mainline = false;
        sec_cfg.relay.serve = RelayServe::Off;
        sec_cfg.relay.find_relays = false;

        // App-wide limits and the metered rule cover every identity.
        let builder = NodeBuilder::new(identity.clone(), sec_cfg.to_node_config())
            .policy(self.primary_node.policy());
        let mut setup = Setup::new(
            Arc::new(RwLock::new(sec_cfg)),
            None,
            identity,
            sec_state,
            self.shut.clone(),
        );
        // What there's one of per device.
        setup.changers = self.primary_node.changers().clone();
        setup.add(modules::connections()).await?;
        let (node, _) = setup.start(builder).await?;

        let mut rx = node.subscribe();
        let tx = self.events.clone();
        let mut shut = self.shut.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut.changed() => break,
                    res = rx.recv() => match res {
                        Ok(ev) => { let _ = tx.send(ev); }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        });

        self.secondary_nodes
            .lock()
            .unwrap()
            .insert(slug.to_string(), node.clone());
        Ok(node)
    }

    fn seed_contact_on(target_node: &Node, peer: PeerId, contact: Option<PeerEntry>) {
        if let Some(c) = contact {
            if !c.addresses.is_empty() || c.name.is_some() {
                target_node.add_peer_record(&PeerRecord {
                    peer,
                    seq: 0,
                    expires_at: u64::MAX,
                    name: c.name.clone(),
                    handle: c.handle.clone(),
                    addresses: c.addresses,
                });
            }
            target_node.set_peer(peer, |e| {
                e.verified |= c.verified;
                if e.name.is_none() {
                    e.name = c.name;
                }
            });
        }
    }

    fn snapshot_secondary_nodes(&self) -> Vec<Node> {
        self.secondary_nodes
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect()
    }

    fn find_owner(&self, id: &TransferId) -> Option<Node> {
        self.secondary_nodes
            .lock()
            .unwrap()
            .values()
            .find(|n| n.transfer(id).is_some())
            .cloned()
    }

    fn list_json(&self) -> Value {
        let g = self.file.lock().unwrap();
        let items: Vec<Value> = g
            .identities
            .iter()
            .map(|r| {
                json!({
                    "slug": r.slug,
                    "label": r.label,
                    "peer_id": r.peer_id,
                    "fingerprint": r.peer_id.fingerprint(),
                    "is_default": r.slug == g.default,
                    "created_at": r.created_at,
                })
            })
            .collect();
        json!({ "default": g.default, "identities": items })
    }

    fn create(&self, slug: Option<String>, label: String) -> Result<Value> {
        let label = label.trim().to_string();
        if label.is_empty() || label.len() > 64 {
            return Err(IpcError::InvalidParams(
                "identity label must be 1..=64 characters".into(),
            ));
        }
        let mut g = self.file.lock().unwrap();
        if g.identities.len() >= MAX_IDENTITIES {
            return Err(IpcError::InvalidParams(format!(
                "at most {MAX_IDENTITIES} identities allowed"
            )));
        }
        let slug = match slug {
            Some(s) => validate_slug(&s).map_err(IpcError::InvalidParams)?,
            None => slug_from_label(&label, &g.identities),
        };
        if g.identities.iter().any(|r| r.slug == slug) {
            return Err(IpcError::InvalidParams(format!(
                "identity {slug:?} already exists"
            )));
        }
        let key_path = key_path_for(&self.state_dir, &slug);
        let id = load_identity_named(&key_path, &keychain_account_for(&slug), self.keychain)?;
        let rec = IdentityRecord {
            slug: slug.clone(),
            label,
            peer_id: id.peer_id(),
            created_at: now_secs(),
        };
        g.identities.push(rec.clone());
        save_identities_file(&self.state_dir, &g)?;
        self.keys.lock().unwrap().insert(slug, id);
        let is_default = rec.slug == g.default;
        Ok(json!({
            "slug": rec.slug,
            "label": rec.label,
            "peer_id": rec.peer_id,
            "fingerprint": rec.peer_id.fingerprint(),
            "is_default": is_default,
            "created_at": rec.created_at,
        }))
    }

    fn rename(&self, slug: String, label: String) -> Result<Value> {
        let label = label.trim().to_string();
        if label.is_empty() || label.len() > 64 {
            return Err(IpcError::InvalidParams(
                "identity label must be 1..=64 characters".into(),
            ));
        }
        let slug = validate_slug(&slug).map_err(IpcError::InvalidParams)?;
        let mut g = self.file.lock().unwrap();
        let rec = g
            .identities
            .iter_mut()
            .find(|r| r.slug == slug)
            .ok_or_else(|| IpcError::NotFound(format!("unknown identity {slug:?}")))?
            .clone();
        let mut updated = rec;
        updated.label = label;
        if let Some(slot) = g.identities.iter_mut().find(|r| r.slug == slug) {
            *slot = updated.clone();
        }
        save_identities_file(&self.state_dir, &g)?;
        Ok(json!({
            "slug": updated.slug,
            "label": updated.label,
            "peer_id": updated.peer_id,
            "fingerprint": updated.peer_id.fingerprint(),
            "is_default": updated.slug == g.default,
            "created_at": updated.created_at,
        }))
    }

    fn delete(&self, slug: String) -> Result<Value> {
        let slug = validate_slug(&slug).map_err(IpcError::InvalidParams)?;
        {
            let mut g = self.file.lock().unwrap();
            if g.identities.len() <= 1 {
                return Err(IpcError::InvalidParams(
                    "cannot delete the only remaining identity".into(),
                ));
            }
            if g.default == slug {
                return Err(IpcError::InvalidParams(
                    "cannot delete the active default identity; switch default first".into(),
                ));
            }
            if slug == self.primary_slug {
                return Err(IpcError::InvalidParams(
                    "cannot delete the active primary daemon identity while running".into(),
                ));
            }
            let pos = g
                .identities
                .iter()
                .position(|r| r.slug == slug)
                .ok_or_else(|| IpcError::NotFound(format!("unknown identity {slug:?}")))?;
            g.identities.remove(pos);
            save_identities_file(&self.state_dir, &g)?;
            self.keys.lock().unwrap().remove(&slug);
            // Stop its node before deleting its folder, or its last save
            // would recreate files in it.
            if let Some(n) = self.secondary_nodes.lock().unwrap().remove(&slug) {
                n.shutdown();
            }
            let _ = std::fs::remove_file(key_path_for(&self.state_dir, &slug));
            let _ = std::fs::remove_dir_all(self.state_dir.join("identities").join(&slug));
            delete_identity_keychain(&keychain_account_for(&slug));
        }
        Ok(json!({ "deleted": slug }))
    }

    fn set_default(&self, slug: String) -> Result<Value> {
        let slug = validate_slug(&slug).map_err(IpcError::InvalidParams)?;
        let mut g = self.file.lock().unwrap();
        if !g.identities.iter().any(|r| r.slug == slug) {
            return Err(IpcError::NotFound(format!("unknown identity {slug:?}")));
        }
        g.default = slug.clone();
        save_identities_file(&self.state_dir, &g)?;
        Ok(json!({ "default": slug }))
    }
}

#[async_trait]
impl IdentityBackend for IdentityManager {
    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    fn transfers_list(&self) -> Vec<TransferSummary> {
        let mut out = Vec::new();
        for n in self.snapshot_secondary_nodes() {
            out.extend(n.transfers());
        }
        out
    }

    fn transfer_get(&self, id: TransferId) -> Option<TransferSummary> {
        self.find_owner(&id).and_then(|n| n.transfer(&id))
    }

    fn transfer_map(&self, id: TransferId) -> Option<TransferMap> {
        self.find_owner(&id).and_then(|n| n.transfer_map(&id))
    }

    fn owns_transfer(&self, id: TransferId) -> bool {
        self.find_owner(&id).is_some()
    }

    async fn send_as(
        &self,
        from_identity: Option<&str>,
        to_peer: PeerId,
        contact: Option<PeerEntry>,
        paths: Vec<PathBuf>,
        opts: SendOptions,
    ) -> Option<Result<TransferId>> {
        let slug = match self.resolve_target_slug(from_identity) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        if slug == self.primary_slug {
            return None;
        }
        let node = match self.ensure_node(&slug).await {
            Ok(n) => n,
            Err(e) => return Some(Err(e)),
        };
        Self::seed_contact_on(&node, to_peer, contact);
        Some(
            node.start_send(to_peer, paths, opts)
                .await
                .map_err(IpcError::from),
        )
    }

    fn accept(&self, id: TransferId, opts: AcceptOptions) -> Option<Result<()>> {
        self.find_owner(&id)
            .map(|n| n.accept(id, opts).map_err(IpcError::from))
    }

    fn reject(&self, id: TransferId, reason: String) -> Option<Result<()>> {
        self.find_owner(&id)
            .map(|n| n.reject(id, reason).map_err(IpcError::from))
    }

    fn owner_node(&self, id: TransferId) -> Option<Node> {
        self.find_owner(&id)
    }

    fn pause(&self, id: TransferId) -> Option<Result<()>> {
        self.find_owner(&id)
            .map(|n| n.pause(id).map_err(IpcError::from))
    }

    fn resume(&self, id: TransferId) -> Option<Result<()>> {
        self.find_owner(&id)
            .map(|n| n.resume(id).map_err(IpcError::from))
    }

    fn retry(&self, id: TransferId) -> Option<Result<()>> {
        self.find_owner(&id)
            .map(|n| n.retry(id).map_err(IpcError::from))
    }

    fn cancel(&self, id: TransferId, reason: String) -> Option<Result<()>> {
        self.find_owner(&id)
            .map(|n| n.cancel(id, reason).map_err(IpcError::from))
    }

    fn remove(&self, id: TransferId) -> Option<Result<()>> {
        self.find_owner(&id)
            .map(|n| n.remove(id).map_err(IpcError::from))
    }
}

#[async_trait]
impl MethodHandler for IdentityManager {
    async fn call(&self, method: &str, params: Value) -> Result<Value> {
        let field = |name: &str| params.get(name).cloned().unwrap_or(Value::Null);
        match method {
            "identities.list" => Ok(self.list_json()),
            "identities.create" => {
                let label = match field("label") {
                    Value::String(s) => s,
                    _ => {
                        return Err(IpcError::InvalidParams(
                            "expected {\"label\": \"...\", \"slug\"?: \"...\"}".into(),
                        ))
                    }
                };
                let slug = field("slug").as_str().map(str::to_string);
                self.create(slug, label)
            }
            "identities.rename" => match (field("slug"), field("label")) {
                (Value::String(slug), Value::String(label)) => self.rename(slug, label),
                _ => Err(IpcError::InvalidParams(
                    "expected {\"slug\": \"...\", \"label\": \"...\"}".into(),
                )),
            },
            "identities.delete" => match field("slug") {
                Value::String(slug) => self.delete(slug),
                _ => Err(IpcError::InvalidParams(
                    "expected {\"slug\": \"...\"}".into(),
                )),
            },
            "identities.set_default" => match field("slug") {
                Value::String(slug) => self.set_default(slug),
                _ => Err(IpcError::InvalidParams(
                    "expected {\"slug\": \"...\"}".into(),
                )),
            },
            "identities.send" => {
                #[derive(Deserialize)]
                struct Params {
                    #[serde(default)]
                    from_identity: Option<String>,
                    to: String,
                    paths: Vec<PathBuf>,
                    #[serde(default)]
                    message: Option<String>,
                    #[serde(default)]
                    modules: Option<Vec<String>>,
                }
                let p: Params = serde_json::from_value(params)
                    .map_err(|e| IpcError::InvalidParams(e.to_string()))?;
                if p.paths.is_empty() {
                    return Err(IpcError::InvalidParams("paths cannot be empty".into()));
                }
                let peer_id = if let Ok(id) = p.to.trim().parse::<PeerId>() {
                    id
                } else {
                    self.primary_node
                        .peers()
                        .into_iter()
                        .find(|e| {
                            e.handle.as_deref() == Some(p.to.trim())
                                || e.name.as_deref() == Some(p.to.trim())
                        })
                        .and_then(|e| e.peer)
                        .ok_or_else(|| {
                            IpcError::NotFound(format!("unknown target peer {:?}", p.to))
                        })?
                };
                let contact = self
                    .primary_node
                    .peers()
                    .into_iter()
                    .find(|c| c.peer == Some(peer_id));
                let opts = SendOptions {
                    message: p.message,
                    chunk_size: None,
                    modules: p.modules,
                };
                let tid = match self
                    .send_as(
                        p.from_identity.as_deref(),
                        peer_id,
                        contact,
                        p.paths.clone(),
                        opts.clone(),
                    )
                    .await
                {
                    Some(res) => res?,
                    None => self.primary_node.start_send(peer_id, p.paths, opts).await?,
                };
                Ok(json!({ "id": tid }))
            }
            other => Err(IpcError::NotFound(format!("unknown method {other:?}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrates_default_creates_secondary_and_routes_send() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let dl = dir.path().join("dl");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::create_dir_all(&dl).unwrap();

        // Pre-populate legacy identity.key
        let orig = Identity::load_or_create(&state.join("identity.key")).unwrap();

        let (catalog, def_slug, def_id) = load_default_identity_for_daemon(&state, false).unwrap();
        assert_eq!(def_slug, "default");
        assert_eq!(def_id.peer_id(), orig.peer_id());

        let mut dcfg = DaemonConfig::default();
        dcfg.transports.tcp_bind = "127.0.0.1:0".into();
        dcfg.discovery.lan = false;
        dcfg.discovery.rendezvous = false;
        dcfg.transports.relay = false;
        dcfg.node.state_dir = Some(state.clone());
        dcfg.node.download_dir = Some(dl.clone());
        let shared_cfg = Arc::new(RwLock::new(dcfg.clone()));

        let primary = NodeBuilder::new(def_id.clone(), dcfg.to_node_config())
            .start()
            .await
            .unwrap();
        let (shut_tx, shut_rx) = watch::channel(false);
        let mgr = IdentityManager::new(catalog, def_slug, primary.clone(), shared_cfg, shut_rx);

        // Create secondary identity "work"
        let created = mgr
            .call(
                "identities.create",
                json!({ "slug": "work", "label": "Work Laptop" }),
            )
            .await
            .unwrap();
        assert_eq!(created["slug"], "work");
        let work_peer: PeerId = created["peer_id"].as_str().unwrap().parse().unwrap();
        assert_ne!(work_peer, orig.peer_id());

        // Cannot delete default identity
        assert!(mgr
            .call("identities.delete", json!({ "slug": "default" }))
            .await
            .is_err());

        // Route a transfer from "work" to an unreachable peer; verify sender side creates transfer
        // inside secondary node (and not primary node).
        let src_file = dir.path().join("hello.txt");
        std::fs::write(&src_file, b"hello multi-identity").unwrap();
        let target = Identity::generate().peer_id();
        let tid = mgr
            .send_as(
                Some("work"),
                target,
                None,
                vec![src_file],
                SendOptions::default(),
            )
            .await
            .expect("handled by secondary node")
            .unwrap();

        assert!(primary.transfer(&tid).is_none());
        assert!(mgr.owns_transfer(tid));
        assert_eq!(mgr.transfers_list().len(), 1);
        mgr.cancel(tid, "test cleanup".into()).unwrap().unwrap();

        // Reload from disk preserves both identities cleanly.
        let (reloaded, _, _) = load_default_identity_for_daemon(&state, false).unwrap();
        assert_eq!(reloaded.file.identities.len(), 2);

        // Switch default to "work", then verify we can still list both and restore default.
        mgr.call("identities.set_default", json!({ "slug": "work" }))
            .await
            .unwrap();
        let list = mgr.call("identities.list", json!({})).await.unwrap();
        assert_eq!(list["default"], "work");

        // Switching default back allows deleting "work".
        mgr.call("identities.set_default", json!({ "slug": "default" }))
            .await
            .unwrap();
        mgr.call("identities.delete", json!({ "slug": "work" }))
            .await
            .unwrap();
        let list_after = mgr.call("identities.list", json!({})).await.unwrap();
        assert_eq!(list_after["identities"].as_array().unwrap().len(), 1);

        let _ = shut_tx.send(true);
        primary.shutdown();
    }
}
