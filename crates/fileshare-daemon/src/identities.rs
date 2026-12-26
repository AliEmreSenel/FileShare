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
    engine::{Event, Node, NodeBuilder, SendOptions, TransferSummary},
    id::PeerId,
    manifest::TransferId,
    store::{now_secs, write_atomic, FsStore, PeerEntry, StateStore},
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

pub(crate) const IDENTITIES_FILE: &str = "identities.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub slug: String,
    pub label: String,
    pub peer_id: PeerId,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct IdentitiesFile {
    default: String,
    identities: Vec<IdentityRecord>,
    /// What each was about to send is in its own place. Older versions had one
    /// for whichever is the default.
    #[serde(default)]
    sorted: bool,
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

/// The transfers of an identity are here, whichever is the default.
pub fn transfers_of(state_dir: &Path, slug: &str) -> PathBuf {
    if slug == "default" {
        state_dir.to_path_buf()
    } else {
        own_dir(state_dir, slug)
    }
}

/// What else there is of an identity while it isn't the default.
fn own_dir(state_dir: &Path, slug: &str) -> PathBuf {
    state_dir.join("identities").join(slug).join("state")
}

/// Older versions kept transfers where those of the default identity were,
/// even after another one became that. Put each where it's looked for.
fn sort_transfers(
    state_dir: &Path,
    keys: &HashMap<String, Identity>,
) -> fileshare_core::Result<()> {
    let owners: HashMap<_, _> = keys.iter().map(|(slug, id)| (id.peer_id(), slug)).collect();
    for slug in keys.keys() {
        let from = transfers_of(state_dir, slug);
        if !from.join("transfers").exists() {
            continue;
        }
        for (rec, signed) in FsStore::open(&from)?.load_all()? {
            let owner = signed.open().ok().and_then(|m| rec.owner(&m));
            let Some(&of) = owner
                .and_then(|key| owners.get(&key))
                .filter(|&of| *of != slug)
            else {
                continue;
            };
            let to = transfers_of(state_dir, of);
            for (dir, name) in [
                ("sealed", format!("{}.box", rec.id)),
                ("transfers", rec.id.to_string()),
            ] {
                let from = from.join(dir).join(&name);
                if from.exists() {
                    std::fs::create_dir_all(to.join(dir))?;
                    std::fs::rename(from, to.join(dir).join(name))?;
                }
            }
        }
    }
    Ok(())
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

/// The list in `state_dir`. If it's damaged, or there's none yet, it's made of
/// the keys that are there: whatever happens to it, no identity is lost.
fn load_identities_file(state_dir: &Path) -> std::io::Result<IdentitiesFile> {
    let path = state_dir.join(IDENTITIES_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<IdentitiesFile>(&bytes) {
            Ok(file) if !file.identities.is_empty() => return Ok(file),
            _ => {
                let kept = path.with_extension("json.damaged");
                tracing::warn!("the identities can't be read, see {}", kept.display());
                std::fs::rename(&path, kept)?;
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut slugs = Vec::new();
    for at in std::fs::read_dir(state_dir.join("identities"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let at = at.path();
        let slug = at.file_stem().and_then(|s| s.to_str());
        let slug = slug.filter(|s| validate_slug(s).is_ok_and(|v| v == *s));
        if let (Some(slug), Some("key")) = (slug, at.extension().and_then(|e| e.to_str())) {
            slugs.push(slug.to_string());
        }
    }
    slugs.sort();
    if slugs.is_empty() || key_path_for(state_dir, "default").exists() {
        slugs.insert(0, "default".to_string());
    }
    let record = |slug: String| IdentityRecord {
        label: match slug.as_str() {
            "default" => "Default".to_string(),
            _ => slug.clone(),
        },
        slug,
        peer_id: PeerId([0; 32]),
        created_at: now_secs(),
    };
    Ok(IdentitiesFile {
        sorted: false,
        default: slugs[0].clone(),
        identities: slugs.into_iter().map(record).collect(),
    })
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
    let mut file = load_identities_file(state_dir)?;
    let was = file.clone();
    if !file.identities.iter().any(|r| r.slug == file.default) {
        file.default = file.identities[0].slug.clone();
    }
    let mut keys = HashMap::new();
    for rec in &mut file.identities {
        let key = load_identity_named(
            &key_path_for(state_dir, &rec.slug),
            &keychain_account_for(&rec.slug),
            keychain,
        );
        match key {
            Ok(id) => {
                rec.peer_id = id.peer_id();
                keys.insert(rec.slug.clone(), id);
            }
            // The others work without it.
            Err(e) if rec.slug != file.default => {
                tracing::warn!(slug = rec.slug, "this identity can't be used: {e}");
            }
            Err(e) => return Err(e.into()),
        }
    }
    if !file.sorted {
        let [from, to] = ["default", &file.default].map(|slug| transfers_of(state_dir, slug));
        let from = from.join("sending");
        if from.exists() && file.default != "default" {
            std::fs::create_dir_all(&to)?;
            std::fs::rename(from, to.join("sending"))?;
        }
        file.sorted = true;
    }
    if file != was || !state_dir.join(IDENTITIES_FILE).exists() {
        save_identities_file(state_dir, &file)?;
    }
    if let Err(e) = sort_transfers(state_dir, &keys) {
        tracing::warn!("some transfers may be missing: {e}");
    }
    let def_slug = file.default.clone();
    let def_id = keys[&def_slug].clone();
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
            let state = transfers_of(&self.state_dir, &slug);
            // On their way, or still being made ready.
            let some =
                |dir| std::fs::read_dir(state.join(dir)).is_ok_and(|mut d| d.next().is_some());
            if some("transfers") || some("sending") {
                if let Err(e) = self.ensure_node(&slug).await {
                    tracing::warn!(%slug, "failed to resume secondary identity node: {e}");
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
        let picked = sec_cfg.picked_dir();
        let sec_state = own_dir(&self.state_dir, slug);
        std::fs::create_dir_all(&sec_state)?;
        let transfers = transfers_of(&self.state_dir, slug);
        let store = FsStore::open(&transfers).map_err(IpcError::from)?;
        sec_cfg.node.state_dir = Some(transfers);
        sec_cfg.transports.tcp_bind = "0.0.0.0:0".to_string();
        sec_cfg.transports.quic = false;
        sec_cfg.transports.webrtc = false;
        sec_cfg.discovery.lan = false;
        sec_cfg.discovery.kad = false;
        sec_cfg.discovery.mainline = false;
        sec_cfg.relay.serve = RelayServe::Off;
        sec_cfg.relay.find_relays = false;

        // App-wide limits and the metered rule cover every identity.
        let mut config = sec_cfg.to_node_config();
        config.picked = Some(picked);
        let builder = NodeBuilder::new(identity.clone(), config)
            .store(Arc::new(store.peers_in(&sec_state)))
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
                    ev = Event::next(&mut rx) => match ev {
                        Some(ev) => { let _ = tx.send(ev); }
                        None => break,
                    }
                }
            }
        });

        let mut nodes = self.secondary_nodes.lock().unwrap();
        // It may have been deleted meanwhile.
        if !self.keys.lock().unwrap().contains_key(slug) {
            node.shutdown();
            self.clear(slug)?;
            return Err(IpcError::NotFound(format!("unknown identity {slug:?}")));
        }
        nodes.insert(slug.to_string(), node.clone());
        drop(nodes);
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
            let _ = target_node.set_peer(peer, |e| {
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

    /// Change the list once that's on disk, so that nobody sees what a crash,
    /// or a full disk, would undo.
    fn change<R>(
        &self,
        list: &mut IdentitiesFile,
        change: impl FnOnce(&mut IdentitiesFile) -> R,
    ) -> Result<R> {
        let mut new = list.clone();
        let done = change(&mut new);
        save_identities_file(&self.state_dir, &new)?;
        *list = new;
        Ok(done)
    }

    /// Delete all there is of an identity that's not on the list.
    fn clear(&self, slug: &str) -> std::io::Result<()> {
        if self.keychain {
            delete_identity_keychain(&keychain_account_for(slug));
        }
        let gone = |done: std::io::Result<()>| match done {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
        gone(std::fs::remove_file(key_path_for(&self.state_dir, slug)))?;
        let transfers = transfers_of(&self.state_dir, slug);
        for dir in ["transfers", "sending", "sealed", "made"] {
            gone(std::fs::remove_dir_all(transfers.join(dir)))?;
        }
        gone(std::fs::remove_dir_all(
            self.state_dir.join("identities").join(slug),
        ))
    }

    fn create(&self, slug: Option<String>, label: String) -> Result<Value> {
        let label = label.trim().to_string();
        if label.is_empty() || label.chars().count() > 64 {
            return Err(IpcError::InvalidParams(
                "identity label must be 1..=64 characters".into(),
            ));
        }
        let mut g = self.file.lock().unwrap();
        let slug = match slug {
            Some(s) => validate_slug(&s).map_err(IpcError::InvalidParams)?,
            None => slug_from_label(&label, &g.identities),
        };
        if g.identities.iter().any(|r| r.slug == slug) {
            return Err(IpcError::InvalidParams(format!(
                "identity {slug:?} already exists"
            )));
        }
        // One that was deleted doesn't come back, also if that was cut short.
        self.clear(&slug)?;
        let key_path = key_path_for(&self.state_dir, &slug);
        let id = load_identity_named(&key_path, &keychain_account_for(&slug), self.keychain)?;
        let rec = IdentityRecord {
            slug: slug.clone(),
            label,
            peer_id: id.peer_id(),
            created_at: now_secs(),
        };
        self.change(&mut g, |g| g.identities.push(rec.clone()))?;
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
        if label.is_empty() || label.chars().count() > 64 {
            return Err(IpcError::InvalidParams(
                "identity label must be 1..=64 characters".into(),
            ));
        }
        let slug = validate_slug(&slug).map_err(IpcError::InvalidParams)?;
        let mut g = self.file.lock().unwrap();
        let updated = self.change(&mut g, |g| {
            let rec = g.identities.iter_mut().find(|r| r.slug == slug)?;
            rec.label = label;
            Some(rec.clone())
        })?;
        let updated =
            updated.ok_or_else(|| IpcError::NotFound(format!("unknown identity {slug:?}")))?;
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
            self.change(&mut g, |g| g.identities.remove(pos))?;
            self.keys.lock().unwrap().remove(&slug);
            // Stop its node before deleting its folder, or its last save
            // would recreate files in it.
            if let Some(n) = self.secondary_nodes.lock().unwrap().remove(&slug) {
                n.shutdown();
            }
            if let Err(e) = self.clear(&slug) {
                tracing::warn!(%slug, "some of this identity is still there: {e}");
            }
            // Nothing can be sent as this one any more.
            for contact in self.primary_node.peers() {
                let theirs = contact.preferred_identity.as_deref() == Some(slug.as_str());
                if let Some(peer) = contact.peer.filter(|_| theirs) {
                    let _ = self
                        .primary_node
                        .set_peer(peer, |c| c.preferred_identity = None);
                }
            }
        }
        Ok(json!({ "deleted": slug }))
    }

    fn set_default(&self, slug: String) -> Result<Value> {
        let slug = validate_slug(&slug).map_err(IpcError::InvalidParams)?;
        let mut g = self.file.lock().unwrap();
        if !g.identities.iter().any(|r| r.slug == slug) {
            return Err(IpcError::NotFound(format!("unknown identity {slug:?}")));
        }
        self.change(&mut g, |g| g.default = slug.clone())?;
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

    fn connected(&self) -> Vec<PeerId> {
        let all = self.snapshot_secondary_nodes();
        all.iter().flat_map(Node::connected).collect()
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

    fn owner_node(&self, id: TransferId) -> Option<Node> {
        self.find_owner(&id)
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
            other => Err(IpcError::NotFound(format!("unknown method {other:?}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::engine::NodeConfig;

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
        let holder = mgr.owner_node(tid).unwrap();
        assert_eq!(mgr.transfers_list().len(), 1);
        holder.cancel(tid, "test cleanup").unwrap();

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

    /// FileShare, as it starts with this folder.
    async fn start(state: &Path) -> (Arc<IdentityManager>, PeerId) {
        let (catalog, slug, id) = load_default_identity_for_daemon(state, false).unwrap();
        let node = NodeBuilder::new(id.clone(), NodeConfig::new(state.join("node"), state));
        let shut = watch::channel(false).1;
        let node = node.start().await.unwrap();
        node.shutdown();
        let mgr = IdentityManager::new(catalog, slug, node, Default::default(), shut);
        (mgr, id.peer_id())
    }

    impl IdentityManager {
        fn has(&self, slug: &str) -> Option<PeerId> {
            let listed = self.file.lock().unwrap();
            let listed = listed.identities.iter().find(|r| r.slug == slug)?.peer_id;
            let key = self.keys.lock().unwrap().get(slug)?.peer_id();
            assert_eq!(listed, key);
            Some(key)
        }
        fn new_work(&self) -> Result<PeerId> {
            self.create(Some("work".into()), "Work".into())?;
            Ok(self.has("work").unwrap())
        }
    }

    /// Contacts know a device by its key. So whatever happens to the list, and
    /// whenever the power goes out, FileShare starts with the keys it had.
    #[tokio::test]
    async fn no_key_is_lost_and_none_comes_back() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        let (mgr, me) = start(state).await;
        let work = mgr.new_work().unwrap();
        let (list, key) = (state.join(IDENTITIES_FILE), key_path_for(state, "work"));
        let same = async |state: &Path| {
            let (mgr, is) = start(state).await;
            assert_eq!((is, mgr.has("default")), (me, Some(me)));
            assert_eq!(mgr.has("work"), Some(work));
            mgr
        };

        #[cfg(unix)]
        for at in [&list, &key] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(at).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", at.display());
        }
        let whole = std::fs::read(&list).unwrap();
        for end in 0..whole.len() {
            std::fs::write(&list, &whole[..end]).unwrap();
            same(state).await;
        }
        std::fs::remove_file(&list).unwrap();
        let mgr = same(state).await;

        // What can't be saved doesn't count.
        std::fs::remove_file(&list).unwrap();
        std::fs::create_dir(&list).unwrap();
        assert!(mgr.create(Some("home".into()), "Home".into()).is_err());
        assert!(mgr.delete("work".into()).is_err());
        assert!(mgr.rename("work".into(), "Other".into()).is_err());
        assert!(mgr.set_default("work".into()).is_err());
        assert_eq!((mgr.has("home"), mgr.has("work")), (None, Some(work)));
        assert_eq!(mgr.list_json()["default"], "default");
        std::fs::remove_dir(&list).unwrap();
        let mgr = same(state).await;

        // The power goes out right after it was taken off the list.
        let old = std::fs::read(&key).unwrap();
        mgr.delete("work".into()).unwrap();
        assert!(!key.exists());
        std::fs::write(&key, old).unwrap();
        let sent = state.join("identities/work/state/transfers/1");
        std::fs::create_dir_all(&sent).unwrap();
        let (mgr, is) = start(state).await;
        assert_eq!((is, mgr.has("work")), (me, None));
        let new = mgr.new_work().unwrap();
        assert!(new != work && !sent.exists());

        // One key that's damaged stops nothing else, and isn't replaced.
        std::fs::write(&key, "short").unwrap();
        let (mgr, is) = start(state).await;
        assert_eq!((is, mgr.has("work")), (me, None));
        assert_eq!(std::fs::read(&key).unwrap(), b"short");
        // This device's own, neither.
        std::fs::write(key_path_for(state, "default"), "short").unwrap();
        assert!(load_default_identity_for_daemon(state, false).is_err());
    }

    /// Whoever was about to send something does so, not the default identity
    /// of old.
    #[test]
    fn what_older_versions_were_sending() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        for slug in ["default", "work"] {
            Identity::load_or_create(&key_path_for(state, slug)).unwrap();
        }
        let mut list = load_identities_file(state).unwrap();
        list.default = "work".into();
        let mut old = serde_json::to_value(&list).unwrap();
        old.as_object_mut().unwrap().remove("sorted");
        std::fs::write(state.join(IDENTITIES_FILE), old.to_string()).unwrap();
        let send = |slug| transfers_of(state, slug).join("sending/1.json");
        let write = |at: PathBuf| {
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, "it").unwrap();
        };
        write(send("default"));
        let start = || load_default_identity_for_daemon(state, false).unwrap().1;
        assert_eq!(start(), "work");
        assert!(send("work").exists() && !send("default").exists());
        // From then on that's the other's own.
        write(send("default"));
        assert_eq!(start(), "work");
        assert!(send("work").exists() && send("default").exists());
    }
}
