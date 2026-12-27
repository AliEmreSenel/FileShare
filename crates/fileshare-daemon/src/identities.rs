//! Multi-identity key storage, a node for each identity, and `identities.*` IPC.
//!
//! Each identity has a human label, a unique URL-safe `slug`, and its own Ed25519
//! [`Identity`] keypair stored in `<state_dir>/identity.key` (for `"default"`)
//! or `<state_dir>/identities/<slug>.key` (and optionally the system keychain).
//!
//! Existing installs with a lone `identity.key` auto-migrate on startup into
//! `<state_dir>/identities.json` with slug `"default"`. Every other identity has a
//! [`Node`] with its key, on a port of its own: contacts reach it as well. The
//! contacts and the settings are the user's, and count for all of them.

use crate::groups::Groups;
use crate::{
    config::{apply_live, DaemonConfig, RelayServe},
    identity::{delete_identity_keychain, load_identity_named},
    module::Setup,
    modules,
};
use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, Node, NodeBuilder},
    id::PeerId,
    store::{now_secs, write_atomic, FsStore, StateStore, PEERS_FILE},
    Identity,
};
use fileshare_ipc::{IdentityBackend, IpcError, MethodHandler, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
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
    /// Something of these may still be on disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    deleted: Vec<String>,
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

/// Everything in the first folder, if there is one, to what's in the second.
fn move_all(from: &Path, to: &Path) -> std::io::Result<()> {
    let all = match std::fs::read_dir(from) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        all => all?.collect::<std::io::Result<Vec<_>>>()?,
    };
    std::fs::create_dir_all(to)?;
    let each = all.into_iter().map(|it| {
        // Its name is a random number: what has it already is the same.
        std::fs::rename(it.path(), to.join(it.file_name()))
    });
    // One that fails doesn't keep the others.
    each.fold(Ok(()), Result::and)
}

/// Older versions kept transfers where those of the default identity were,
/// even after another one became that. Put each where it's looked for.
fn sort_transfers(
    state_dir: &Path,
    keys: &HashMap<String, Identity>,
) -> fileshare_core::Result<()> {
    if keys.len() < 2 {
        return Ok(());
    }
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
                    let moved = std::fs::create_dir_all(to.join(dir))
                        .and_then(|()| std::fs::rename(from, to.join(dir).join(name)));
                    if let Err(e) = moved {
                        tracing::warn!(id = %rec.id, "this transfer may be missing: {e}");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Delete all there is of an identity that's not on the list any more. What
/// can't be deleted now is at the next start.
fn clear(state_dir: &Path, keychain: bool, list: &mut IdentitiesFile, slug: &str) {
    if keychain {
        delete_identity_keychain(&keychain_account_for(slug));
    }
    let transfers = transfers_of(state_dir, slug);
    let dirs = ["transfers", "sending", "sealed", "made"].map(|dir| transfers.join(dir));
    let own = state_dir.join("identities").join(slug);
    let mut done = vec![std::fs::remove_file(key_path_for(state_dir, slug))];
    done.extend(dirs.iter().chain([&own]).map(std::fs::remove_dir_all));
    let left = |e: &std::io::Error| e.kind() != std::io::ErrorKind::NotFound;
    let mut left = done.into_iter().flat_map(|done| done.err().filter(left));
    match left.next() {
        Some(e) => tracing::warn!(%slug, "some of this identity is still there: {e}"),
        None => {
            let mut new = list.clone();
            new.deleted.retain(|s| s != slug);
            if save_identities_file(state_dir, &new).is_ok() {
                *list = new;
            }
        }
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
        deleted: Vec::new(),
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
        let moved = match file.default.as_str() {
            "default" => Ok(()),
            _ => move_all(&from.join("sending"), &to.join("sending")),
        };
        if let Err(e) = &moved {
            tracing::warn!("some files may not be sent: {e}");
        }
        file.sorted = moved.is_ok();
    }
    if file != was || !state_dir.join(IDENTITIES_FILE).exists() {
        save_identities_file(state_dir, &file)?;
    }
    if let Err(e) = sort_transfers(state_dir, &keys) {
        tracing::warn!("some transfers may be missing: {e}");
    }
    for slug in file.deleted.clone() {
        clear(state_dir, keychain, &mut file, &slug);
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

impl IdentityCatalog {
    /// Those that the default identity, `slug`, knew before it was the default
    /// one: from now on they're with all others. So is whom another one used a
    /// code with in an older version, which kept them apart.
    pub fn take_contacts(&self, slug: &str, common: &FsStore) -> Result<()> {
        let mut all = common.load_peers()?;
        let mut known: HashSet<_> = all.iter().map(|p| p.peer).collect();
        let (before, now) = (all.len(), own_dir(&self.state_dir, slug).join(PEERS_FILE));
        for of in self.file.identities.iter().map(|r| r.slug.as_str()) {
            let own = own_dir(&self.state_dir, of);
            if !own.join(PEERS_FILE).exists() {
                continue;
            }
            let theirs = FsStore::open(transfers_of(&self.state_dir, of))?.peers_in(own);
            for mut p in theirs.load_peers()? {
                let old = p.added.is_none() && p.verified;
                if (of == slug || old) && known.insert(p.peer) {
                    // Whoever is the default later, that's whom they know.
                    p.preferred_identity.get_or_insert_with(|| of.into());
                    all.push(p);
                }
            }
        }
        if all.len() != before {
            common.save_peers(&all)?;
        }
        if now.exists() {
            std::fs::remove_file(now)?;
        }
        Ok(())
    }
}

/// An identity that isn't the default one.
struct Other {
    node: Node,
    /// The user's settings, except for what's only the default one's.
    cfg: Arc<RwLock<DaemonConfig>>,
    #[cfg(feature = "rendezvous")]
    relays: Option<fileshare_rendezvous::pool::RelayPool>,
    shut: watch::Sender<bool>,
}

impl Other {
    fn shutdown(&self) {
        self.shut.send_replace(true);
        self.node.shutdown();
    }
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
    others: Mutex<HashMap<String, Other>>,
    events: broadcast::Sender<Event>,
    /// Theirs too.
    groups: Arc<Groups>,
    shut: watch::Receiver<bool>,
}

impl IdentityManager {
    pub fn new(
        catalog: IdentityCatalog,
        primary_slug: String,
        primary_node: Node,
        cfg: Arc<RwLock<DaemonConfig>>,
        groups: Arc<Groups>,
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
            others: Mutex::new(HashMap::new()),
            events,
            groups,
            shut: shut.clone(),
        });
        let all = mgr.clone();
        // `Self::shutdown` ends the others.
        let mut heard = all.primary_node.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut.changed() => break,
                    ev = Event::next(&mut heard) => match ev {
                        Some(Event::PeerUpdated { peer }) => all.follow(Some(peer)),
                        Some(Event::Missed) => all.follow(None),
                        Some(_) => {}
                        None => break,
                    }
                }
            }
        });
        mgr
    }

    /// End all others, and save what they have. `shut` was sent before.
    pub fn shutdown(&self) {
        let others = std::mem::take(&mut *self.others.lock().unwrap());
        others.values().for_each(Other::shutdown);
    }

    /// Whether this device is this one.
    pub fn is_me(&self, peer: &PeerId) -> bool {
        let list = self.file.lock().unwrap();
        list.identities.iter().any(|r| r.peer_id == *peer)
    }

    /// The contacts are the default identity's: what's decided about one there
    /// (or about any of them) counts for all others.
    fn follow(&self, only: Option<PeerId>) {
        for (_, node) in self.nodes() {
            if let Err(e) = self.contacts_for(&node, only) {
                tracing::warn!("a contact may not be the same for every identity: {e}");
            }
        }
    }

    fn contacts_for(&self, node: &Node, only: Option<PeerId>) -> Result<()> {
        let ours = self.primary_node.peers().into_iter();
        let mut ours: HashMap<_, _> = ours.filter_map(|p| Some((p.peer?, p))).collect();
        let theirs = node.peers().into_iter().filter_map(|p| p.peer);
        let all: HashSet<_> = theirs.chain(ours.keys().copied()).collect();
        for peer in all.into_iter().filter(|p| only.is_none_or(|o| o == *p)) {
            node.follow_contact(peer, ours.remove(&peer))?;
        }
        Ok(())
    }

    /// The settings may have changed: they're for all identities.
    pub fn apply_settings(&self) {
        let others = self.others.lock().unwrap();
        let cfg = self.cfg.read().unwrap().clone();
        for (slug, other) in others.iter() {
            let new = self.settings_of(slug, &cfg);
            let _was = std::mem::replace(&mut *other.cfg.write().unwrap(), new);
            apply_live(&cfg, &other.node);
            #[cfg(feature = "rendezvous")]
            if let Some(pool) = &other.relays {
                modules::relay::follow(pool, &other.node, &_was.relay, &cfg.relay);
            }
        }
    }

    fn settings_of(&self, slug: &str, cfg: &DaemonConfig) -> DaemonConfig {
        let mut cfg = cfg.clone();
        cfg.node.state_dir = Some(transfers_of(&self.state_dir, slug));
        // On a port of its own.
        let on = cfg.transports.tcp_bind.parse::<SocketAddr>();
        let on = on.map_or(Ipv4Addr::UNSPECIFIED.into(), |at| at.ip());
        cfg.transports.tcp_bind = SocketAddr::new(on, 0).to_string();
        cfg.node.advertise_addresses.clear();
        cfg.transports.quic = false;
        cfg.transports.webrtc = false;
        cfg.discovery.lan = false;
        cfg.discovery.kad = false;
        cfg.discovery.mainline = false;
        cfg.relay.serve = RelayServe::Off;
        cfg.relay.find_relays = false;
        cfg
    }

    fn running(&self, slug: &str) -> Option<Node> {
        Some(self.others.lock().unwrap().get(slug)?.node.clone())
    }

    /// Start all others: their contacts look for them, and what they were
    /// sending or receiving goes on.
    pub async fn start_others(&self) {
        let slugs: Vec<String> = {
            let g = self.file.lock().unwrap();
            g.identities
                .iter()
                .map(|r| r.slug.clone())
                .filter(|s| s != &self.primary_slug)
                .collect()
        };
        for slug in slugs {
            self.start_other(&slug).await;
        }
    }

    async fn start_other(&self, slug: &str) {
        if let Err(e) = self.ensure_node(slug).await {
            tracing::warn!(%slug, "this identity can't be reached: {e}");
        }
    }

    /// Whether the next start will be as another identity.
    pub fn another_default(&self) -> bool {
        self.file.lock().unwrap().default != self.primary_slug
    }

    fn resolve_target_slug(
        &self,
        requested: Option<&str>,
    ) -> std::result::Result<String, IpcError> {
        let g = self.file.lock().unwrap();
        let raw = requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.primary_slug);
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
        if let Some(n) = self.running(slug) {
            return Ok(n);
        }
        let _guard = self.sec_lock.lock().await;
        if let Some(n) = self.running(slug) {
            return Ok(n);
        }
        let identity = self
            .keys
            .lock()
            .unwrap()
            .get(slug)
            .cloned()
            .ok_or_else(|| IpcError::NotFound(format!("unknown identity {slug:?}")))?;

        let now = self.cfg.read().unwrap().clone();
        let cfg = self.settings_of(slug, &now);
        let sec_state = own_dir(&self.state_dir, slug);
        std::fs::create_dir_all(&sec_state)?;
        let transfers = transfers_of(&self.state_dir, slug);
        let store = FsStore::open(&transfers).map_err(IpcError::from)?;

        // App-wide limits and the metered rule cover every identity.
        let mut config = cfg.to_node_config();
        config.picked = Some(now.picked_dir());
        let builder = NodeBuilder::new(identity.clone(), config)
            .store(Arc::new(store.peers_in(&sec_state)))
            .policy(self.primary_node.policy());
        let cfg = Arc::new(RwLock::new(cfg));
        let (stop, mut shut) = watch::channel(false);
        let mut setup = Setup::new(cfg.clone(), None, identity, transfers, shut.clone());
        // What there's one of per device.
        setup.changers = self.primary_node.changers().clone();
        setup.add(modules::connections()).await?;
        let groups = self.groups.clone();
        setup.run(move |node, shut| groups.run(node, shut));
        let (node, _) = setup.start(builder).await?;
        let other = Other {
            node: node.clone(),
            cfg,
            #[cfg(feature = "rendezvous")]
            relays: setup.shared(),
            shut: stop,
        };

        let mut rx = node.subscribe();
        let tx = self.events.clone();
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

        let mut others = self.others.lock().unwrap();
        if *self.shut.borrow() {
            other.shutdown();
            return Err(fileshare_core::Error::Closed.into());
        }
        others.insert(slug.to_string(), other);
        drop(others);
        // They may have changed while it started, or while it wasn't running.
        self.apply_settings();
        self.contacts_for(&node, None)?;
        Ok(node)
    }

    fn list_json(&self) -> Value {
        let mut running: HashSet<_> = self.others.lock().unwrap().keys().cloned().collect();
        running.insert(self.primary_slug.clone());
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
                    "running": running.contains(&r.slug),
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
        // One that was deleted doesn't come back.
        clear(&self.state_dir, self.keychain, &mut g, &slug);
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

    async fn delete(&self, slug: String) -> Result<Value> {
        let slug = validate_slug(&slug).map_err(IpcError::InvalidParams)?;
        // It isn't started, or made anew, meanwhile.
        let _guard = self.sec_lock.lock().await;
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
            self.change(&mut g, |g| {
                g.identities.remove(pos);
                g.deleted.push(slug.clone());
            })?;
            self.keys.lock().unwrap().remove(&slug);
        }
        // Its last save would make files anew in what's deleted.
        let other = self.others.lock().unwrap().remove(&slug);
        if let Some(other) = other {
            other.node.cancel_all().await;
            other.shutdown();
        }
        let mut list = self.file.lock().unwrap();
        clear(&self.state_dir, self.keychain, &mut list, &slug);
        drop(list);
        // Nothing can be sent as this one any more.
        for contact in self.primary_node.peers() {
            let theirs = contact.preferred_identity.as_deref() == Some(slug.as_str());
            if let Some(peer) = contact.peer.filter(|_| theirs) {
                let _ = self.primary_node.set_peer(peer, |c| {
                    c.preferred_identity = None;
                    c.added = contact.added;
                });
            }
        }
        self.groups.only(|who| self.is_me(who))?;
        // Its transfers are gone too.
        let _ = self.events.send(Event::Missed);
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

    fn nodes(&self) -> Vec<(String, Node)> {
        let all = self.others.lock().unwrap();
        let all = all.iter().map(|(slug, o)| (slug.clone(), o.node.clone()));
        all.collect()
    }

    async fn node_as(&self, who: Option<&str>) -> Result<Node> {
        self.ensure_node(&self.resolve_target_slug(who)?).await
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
                let guard = self.sec_lock.lock().await;
                let made = self.create(slug, label)?;
                drop(guard);
                self.start_other(made["slug"].as_str().unwrap_or_default())
                    .await;
                Ok(made)
            }
            "identities.rename" => match (field("slug"), field("label")) {
                (Value::String(slug), Value::String(label)) => self.rename(slug, label),
                _ => Err(IpcError::InvalidParams(
                    "expected {\"slug\": \"...\", \"label\": \"...\"}".into(),
                )),
            },
            "identities.delete" => match field("slug") {
                Value::String(slug) => self.delete(slug).await,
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
    use crate::people::People;
    use crate::{modules::testing::hub, start_embedded, DaemonOptions, EmbeddedDaemon};
    use fileshare_core::{
        engine::{
            change::{About, Changer, Does, Piece},
            AcceptOptions, NodeConfig, SendOptions,
        },
        store::{PeerEntry, RateLimits, Status},
        transport::Address,
    };
    use fileshare_ipc::{Backend, EmbeddedBackend};
    use std::{
        sync::atomic::{AtomicU32, Ordering},
        time::Duration,
    };

    fn no_groups() -> Arc<Groups> {
        let nowhere = Path::new("/nonexistent");
        let people = People::open(nowhere, Arc::default(), Arc::default());
        Arc::new(Groups::open(nowhere, Arc::default(), Arc::new(people)))
    }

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
        let mgr = IdentityManager::new(
            catalog,
            def_slug,
            primary.clone(),
            shared_cfg,
            no_groups(),
            shut_rx,
        );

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
        let work = mgr.node_as(Some("work")).await.unwrap();
        let sent = work.start_send(target, vec![src_file], SendOptions::default());
        let tid = sent.await.unwrap();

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

    /// Someone the user blocks isn't to reach them as anyone else, and one they
    /// checked is the same person whoever they write to.
    #[tokio::test]
    async fn what_the_user_decides_counts_for_all_identities() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let mut cfg = DaemonConfig::default();
        cfg.transports.tcp_bind = "127.0.0.1:0".into();
        cfg.discovery.lan = false;
        cfg.discovery.rendezvous = false;
        cfg.transports.relay = false;
        cfg.node.state_dir = Some(state.clone());
        cfg.node.download_dir = Some(dir.path().join("dl"));
        let cfg = Arc::new(RwLock::new(cfg));
        let run = async || {
            let (catalog, slug, id) = load_default_identity_for_daemon(&state, false).unwrap();
            let node = NodeBuilder::new(id, cfg.read().unwrap().to_node_config());
            let node = node.start().await.unwrap();
            let shut = watch::channel(false);
            let mgr = IdentityManager::new(
                catalog,
                slug,
                node.clone(),
                cfg.clone(),
                no_groups(),
                shut.1,
            );
            let app = EmbeddedBackend::new(node.clone()).with_identity_backend(mgr.clone());
            (node, mgr, app, shut.0)
        };
        let of = |node: &Node, who| node.peers().into_iter().find(|p| p.peer == Some(who));
        let until = async |it: &dyn Fn() -> bool| {
            for _ in 0..500 {
                if it() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("not for every identity");
        };
        let [ann, bob, eve, zoe] = [(); 4].map(|_| Identity::generate().peer_id());

        let (node, mgr, app, shut) = run().await;
        node.set_peer(ann, |p| {
            p.name = Some("Ann".into());
            p.verified = true;
        })
        .unwrap();
        let new = json!({ "slug": "work", "label": "Work" });
        mgr.call("identities.create", new).await.unwrap();
        // It can be reached at once, and she may be the one who does.
        let work = mgr.running("work").unwrap();
        let known = of(&work, ann).unwrap();
        assert!(known.verified && known.name.as_deref() == Some("Ann"));
        let file = dir.path().join("hello.txt");
        std::fs::write(&file, b"hello").unwrap();
        let send = |to: &str, from: Option<&str>| {
            let what = json!({ "to": to, "from_identity": from, "paths": [&file] });
            app.send_as(serde_json::from_value(what).unwrap())
        };
        let sent = send("Ann", Some("work")).await.unwrap();
        assert!(work.transfer(&sent).is_some());

        // Bob only ever met the other one, and is in the list all the same.
        work.set_peer(bob, |p| p.name = Some("Bob".into())).unwrap();
        let listed = app.peers_list().await.unwrap();
        let listed = listed.iter().find(|p| p.peer == Some(bob)).unwrap();
        // That's whom he knows.
        assert_eq!(listed.preferred_identity.as_deref(), Some("work"));
        let to_bob = send("Bob", None).await.unwrap();
        assert!(work.transfer(&to_bob).is_some());
        let verify = json!({ "peer": bob, "verified": true });
        app.peers_update(serde_json::from_value(verify).unwrap())
            .await
            .unwrap();
        assert_eq!(of(&node, bob).unwrap().name.as_deref(), Some("Bob"));
        until(&|| of(&work, bob).unwrap().verified).await;

        app.peers_block(ann, true).await.unwrap();
        app.peers_block(eve, true).await.unwrap();
        until(&|| [ann, eve].map(|p| of(&work, p).is_some_and(|p| p.blocked)) == [true; 2]).await;
        assert!(!of(&work, ann).unwrap().verified);
        until(&|| work.transfer(&sent).unwrap().status.is_final()).await;

        // Settings as well.
        cfg.write().unwrap().node.download_dir = Some(dir.path().join("new"));
        cfg.write().unwrap().node.display_name = Some("Mine".into());
        mgr.apply_settings();
        assert_eq!(work.download_dir(), dir.path().join("new"));
        assert_eq!(work.display_name().as_deref(), Some("Mine"));

        // What's decided while it isn't running counts too.
        let _ = shut.send(true);
        node.set_peer(bob, |p| p.verified = false).unwrap();
        node.block_peer(zoe, true).unwrap();
        node.shutdown();
        drop((mgr, app));
        let (node, mgr, app, _shut) = run().await;
        mgr.start_others().await;
        let work = mgr.running("work").unwrap();
        assert!(!of(&work, bob).unwrap().verified);
        for who in [ann, eve, zoe] {
            assert!(of(&work, who).unwrap().blocked);
        }
        app.peers_remove(bob).await.unwrap();
        assert!(of(&node, bob).is_none() && of(&work, bob).is_none());
    }

    /// All of FileShare, with this server.
    async fn whole(dir: &Path, server: &str) -> EmbeddedDaemon {
        let config = dir.join("config.toml");
        let settings = format!(
            "[discovery]
            lan = false
            bluetooth = false
            rendezvous_servers = [{server:?}]
            [transports]
            webrtc = false
            tcp_bind = \"127.0.0.1:0\""
        );
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(&config, settings).unwrap();
        let options = DaemonOptions {
            config_path: config,
            state_dir: Some(dir.join("state")),
            download_dir: Some(dir.join("got")),
            socket: Some(dir.join("socket").to_str().unwrap().into()),
            tcp_bind: None,
            display_name: None,
            keychain: false,
            bundled_modules: None,
        };
        start_embedded(options).await.unwrap()
    }

    async fn until(what: &str, is: impl Fn() -> bool) {
        for _ in 0..1000 {
            if is() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what}");
    }

    async fn new_work(daemon: &EmbeddedDaemon) -> Node {
        let new = json!({ "slug": "work", "label": "Work" });
        let new = daemon.backend.call_ext("identities.create", new);
        new.await.unwrap();
        daemon.others.running("work").unwrap()
    }

    async fn a_server() -> String {
        let at = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v2/ws", at.local_addr().unwrap());
        hub(at, Default::default());
        url
    }

    /// A module that what's sent with it can't do without, and that breaks.
    #[derive(Default)]
    struct Needed(AtomicU32);

    #[async_trait::async_trait]
    impl Changer for Needed {
        fn name(&self) -> &str {
            "needed"
        }
        fn does(&self) -> Does {
            Does {
                pack: true,
                ..Does::default()
            }
        }
        async fn begin(&self, _: &About) -> fileshare_core::Result<bool> {
            Ok(true)
        }
        async fn pack(&self, _: &Piece, data: &[u8]) -> fileshare_core::Result<Option<Vec<u8>>> {
            match self.0.fetch_add(1, Ordering::Relaxed) {
                0..10 => Ok(None),
                // Which it can't undo.
                _ => Ok(Some(data.into())),
            }
        }
    }

    /// It's gone from everywhere, and who was sending something to it hears so.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deleted_identity_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (url, dir) = (a_server().await, dir.path());
        let me = whole(&dir.join("me"), &url).await;
        let ann = whole(&dir.join("ann"), &url).await;
        let work = new_work(&me).await;
        // Its own port, but where the user wants it.
        let listens = work.listen_addresses();
        let tcp = listens.iter().find(|a| a.scheme() == "tcp").unwrap();
        assert!(tcp.to_string().starts_with("tcp://127.0.0.1:"));
        let relays = me.others.others.lock().unwrap()["work"].relays.clone();
        let client = relays.unwrap().home_clients().remove(0);
        until("it isn't at the server", || client.is_connected()).await;

        let file = dir.join("file");
        // What's the same all over would be sent once.
        let noise = |mut x: u64| {
            let mut next = || {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            };
            (0..1 << 20).flat_map(|_| next().to_le_bytes()).collect()
        };
        let noise: [Vec<u8>; 2] = [noise(7), noise(8)];
        std::fs::write(&file, &noise[0]).unwrap();
        let slowly = RateLimits {
            upload: Some(2 << 20),
            download: None,
        };
        ann.node.set_rate_limits(slowly);
        for at in listens {
            ann.node.add_peer_address(work.peer_id(), at);
        }
        let id = ann
            .node
            .send(work.peer_id(), vec![file], SendOptions::default());
        let id = id.await.unwrap();
        until("no offer", || work.transfer(&id).is_some()).await;
        let mine = || {
            let mut all = me.node.peers().into_iter();
            all.any(|p| p.peer == Some(ann.node.peer_id()) && !p.is_stranger())
        };
        assert!(!mine());
        me.backend.accept(id, None, None).await.unwrap();
        // Whichever of mine she knows, from then on she's a contact.
        assert!(mine());
        until("nothing comes", || {
            work.transfer(&id).unwrap().bytes_done > 0
        })
        .await;
        let got = || {
            let all = std::fs::read_dir(dir.join("me/got")).unwrap();
            all.map(|f| f.unwrap().file_name()).collect::<Vec<_>>()
        };
        assert_eq!(got().len(), 1, "{:?}", got());

        // One that failed keeps what came, for another try.
        let other = dir.join("other");
        std::fs::write(&other, &noise[1]).unwrap();
        for node in [&ann.node, &work] {
            node.changers().add(Arc::new(Needed::default()));
        }
        let to = work.peer_id();
        let sent = ann.node.send(to, vec![other.clone()], Default::default());
        let failed = sent.await.unwrap();
        until("no offer", || work.transfer(&failed).is_some()).await;
        work.accept(failed, AcceptOptions::default()).unwrap();
        let of = |id| work.transfer(&id).unwrap();
        until("it doesn't fail", || of(failed).status.is_terminal()).await;
        let how = of(failed).status;
        assert!(matches!(how, Status::Failed { .. }), "{how:?}");
        assert_eq!(got().len(), 2, "{:?}", got());

        let gone = json!({ "slug": "work" });
        let gone = me.backend.call_ext("identities.delete", gone);
        gone.await.unwrap();
        assert_eq!(got(), [""; 0]);
        assert!(matches!(
            ann.node.transfer(&id).unwrap().status,
            Status::Cancelled { .. }
        ));
        until("it's still at the server", || !client.is_connected()).await;
        let own = dir.join("me/state/identities");
        assert_eq!(std::fs::read_dir(&own).unwrap().count(), 0);
        for one in [&me, &ann] {
            one.shutdown();
        }
        // If that was cut short, it's done at the next start.
        drop((me, work));
        let list = dir.join("me/state").join(IDENTITIES_FILE);
        let mut all: Value = serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
        all["deleted"] = json!(["work"]);
        std::fs::write(&list, all.to_string()).unwrap();
        std::fs::write(own.join("work.key"), "left").unwrap();
        std::fs::create_dir_all(own.join("work/state")).unwrap();
        whole(&dir.join("me"), &url).await.shutdown();
        assert_eq!(std::fs::read_dir(&own).unwrap().count(), 0);
        let all = std::fs::read_to_string(&list).unwrap();
        assert!(!all.contains("deleted"), "{all}");
    }

    /// Whoever uses someone's code is who that one hears from.
    #[tokio::test(flavor = "multi_thread")]
    async fn who_uses_a_code_is_who_sends() {
        let dir = tempfile::tempdir().unwrap();
        let (url, dir) = (a_server().await, dir.path());
        let me = whole(&dir.join("me"), &url).await;
        let bob = whole(&dir.join("bob"), &url).await;
        let work = new_work(&me).await;
        let file = dir.join("file");
        std::fs::write(&file, "file").unwrap();
        let code = bob.backend.code_create(None).await.unwrap().code;
        let what = json!({ "to": code, "from_identity": "work", "paths": [&file] });
        let what = serde_json::from_value(what).unwrap();
        let id = me.backend.send_as(what).await.unwrap();
        until("no offer", || bob.node.transfer(&id).is_some()).await;
        assert_eq!(bob.node.transfer(&id).unwrap().peer, work.peer_id());
        let verified = |node: &Node, who| {
            let all = node.peers().into_iter();
            all.filter(|p| p.peer == Some(who)).any(|p| p.verified)
        };
        assert!(verified(&bob.node, work.peer_id()));
        // To me he's one of my contacts, and that's what I am to him.
        assert!(verified(&me.node, bob.node.peer_id()));
        let again = json!({ "to": bob.node.peer_id(), "paths": [&file] });
        let again = serde_json::from_value(again).unwrap();
        let again = me.backend.send_as(again).await.unwrap();
        assert!(work.transfer(&again).is_some());
        for one in [&me, &bob] {
            one.shutdown();
        }
    }

    /// What the user calls someone shows everywhere at once, also if nobody asked
    /// for all contacts since.
    #[tokio::test(flavor = "multi_thread")]
    async fn names_are_as_the_user_has_them_now() {
        let dir = tempfile::tempdir().unwrap();
        let (url, dir) = (a_server().await, dir.path());
        let me = whole(dir, &url).await;
        let [phone, laptop] = [(); 2].map(|_| Identity::generate().peer_id());
        let file = dir.join("file");
        std::fs::write(&file, "file").unwrap();
        let what = json!({ "to": phone, "paths": [&file] });
        let what = serde_json::from_value(what).unwrap();
        me.backend.send_as(what).await.unwrap();
        let shown = async || {
            let all = me.backend.transfers_list().await.unwrap();
            all[0].peer_name.clone()
        };
        let update = async |peer: PeerId, name: &str| {
            let new = json!({ "peer": peer, "name": name });
            let new = serde_json::from_value(new).unwrap();
            me.backend.peers_update(new).await.unwrap();
        };
        assert_eq!(shown().await, None);
        for name in ["iPhone", "Mom"] {
            update(phone, name).await;
            let soon = async {
                while shown().await.as_deref() != Some(name) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            let soon = tokio::time::timeout(Duration::from_secs(10), soon).await;
            soon.expect("the old name");
        }
        // It's the first of all her devices' names that she has.
        update(laptop, "Anna").await;
        let mut told = me.backend.subscribe().await.unwrap();
        let ways = json!({ "ways": [laptop, phone] });
        me.backend.call_ext("people.join", ways).await.unwrap();
        while !matches!(told.recv().await.unwrap(), Event::GroupsChanged) {}
        let all = me
            .backend
            .call_ext("people.list", Value::Null)
            .await
            .unwrap();
        assert_eq!(shown().await.as_deref(), all[0]["name"].as_str());
        me.shutdown();
    }

    /// Whichever is the default, all have the same contacts, and each is
    /// reached where it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_default_keeps_all_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let (url, dir) = (a_server().await, dir.path());
        let of = |node: &Node, who| node.peers().into_iter().find(|p| p.peer == Some(who));
        let [ann, bob, zoe] = [(); 3].map(|_| Identity::generate().peer_id());
        let at = Address::new("tcp://10.1.2.3:4").unwrap();
        let port = |node: &Node| {
            let all = node.listen_addresses();
            all.into_iter().find(|a| a.scheme() == "tcp").unwrap()
        };

        let me = whole(dir, &url).await;
        let work = new_work(&me).await;
        let ports = [&me.node, &work].map(port);
        let known = |p: &mut PeerEntry| (p.verified, p.addresses) = (true, vec![at.clone()]);
        me.node.set_peer(ann, known).unwrap();
        // They only ever met Work, one of them without the user knowing.
        work.set_peer(bob, |p| p.verified = true).unwrap();
        work.set_peer(zoe, |p| p.added = Some(false)).unwrap();
        for _ in 0..2 {
            let default = json!({ "slug": "work" });
            let default = me.backend.call_ext("identities.set_default", default);
            default.await.unwrap();
        }
        // Until FileShare starts again, it's the same for everything.
        let file = dir.join("file");
        std::fs::write(&file, "file").unwrap();
        let what = json!({ "to": ann, "paths": [&file] });
        let what = serde_json::from_value(what).unwrap();
        let sent = me.backend.send_as(what).await.unwrap();
        assert!(me.node.transfer(&sent).is_some());
        let as_work = work.peer_id();
        me.shutdown();
        for which in ["work", "default"] {
            let own = transfers_of(&dir.join("state"), which);
            assert!(own.join("closed").exists(), "{which} didn't save");
        }
        drop((me, work));

        let me = whole(dir, &url).await;
        assert_eq!(me.node.peer_id(), as_work);
        let old = me.others.running("default").unwrap();
        assert_eq!([&old, &me.node].map(port), ports);
        let all = me.backend.peers_list().await.unwrap();
        assert_eq!(all.len(), 3);
        for node in [&me.node, &old] {
            let ann = of(node, ann).unwrap();
            assert!(ann.verified && ann.addresses.contains(&at));
        }
        let bob = of(&me.node, bob).unwrap();
        assert!(bob.verified && bob.preferred_identity.as_deref() == Some("work"));
        assert!(of(&me.node, zoe).unwrap().is_stranger() && of(&old, zoe).is_none());
        // It's taken over once: whom I remove stays away.
        me.backend.peers_remove(zoe).await.unwrap();
        me.shutdown();
        drop((me, old));
        let me = whole(dir, &url).await;
        assert!(of(&me.node, zoe).is_none());
        me.shutdown();
    }

    /// 0.2 kept whom an identity met with that one, and listed only the default
    /// one's.
    #[tokio::test]
    async fn contacts_of_an_older_version_stay_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        let [ann, bob, zoe] = [(); 3].map(|_| Identity::generate().peer_id());
        let (mgr, _) = start(state).await;
        let new = json!({ "slug": "work", "label": "Work" });
        mgr.call("identities.create", new).await.unwrap();
        mgr.shutdown();
        let was = |who, verified| {
            json!({
                "peer": who, "name": null, "nickname": false, "handle": null,
                "verified": verified, "auto_accept": false, "dest_dir": null,
                "addresses": ["tcp://10.1.2.3:4"], "last_seen": 1,
            })
        };
        let theirs = own_dir(state, "work").join(PEERS_FILE);
        std::fs::write(state.join(PEERS_FILE), json!([was(ann, false)]).to_string()).unwrap();
        let of_work = json!([was(ann, true), was(bob, true), was(zoe, false)]);
        std::fs::write(&theirs, of_work.to_string()).unwrap();

        // However often it starts before anything else is saved.
        for _ in 0..2 {
            let (catalog, slug, _) = load_default_identity_for_daemon(state, false).unwrap();
            let common = FsStore::open(state).unwrap();
            catalog.take_contacts(&slug, &common).unwrap();
            let all = common.load_peers().unwrap();
            // Bob used a code with it. Whoever else it met wasn't listed.
            assert_eq!(all.len(), 2, "{all:?}");
            assert!(all[0].peer == Some(ann) && !all[0].verified);
            let now = &all[1];
            assert!(now.peer == Some(bob) && now.verified && !now.is_stranger());
            assert_eq!(now.preferred_identity.as_deref(), Some("work"));
        }
        assert!(theirs.exists());
    }

    /// FileShare, as it starts with this folder.
    async fn start(state: &Path) -> (Arc<IdentityManager>, PeerId) {
        let (catalog, slug, id) = load_default_identity_for_daemon(state, false).unwrap();
        let node = NodeBuilder::new(id.clone(), NodeConfig::new(state.join("node"), state));
        let shut = watch::channel(false).1;
        let node = node.start().await.unwrap();
        node.shutdown();
        let mgr = IdentityManager::new(catalog, slug, node, Default::default(), no_groups(), shut);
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
        assert!(mgr.delete("work".into()).await.is_err());
        assert!(mgr.rename("work".into(), "Other".into()).is_err());
        assert!(mgr.set_default("work".into()).is_err());
        assert_eq!((mgr.has("home"), mgr.has("work")), (None, Some(work)));
        assert_eq!(mgr.list_json()["default"], "default");
        std::fs::remove_dir(&list).unwrap();
        let mgr = same(state).await;

        // The power goes out right after it was taken off the list.
        let old = std::fs::read(&key).unwrap();
        mgr.delete("work".into()).await.unwrap();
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
        // It had sent something itself, too.
        let own = send("work").with_file_name("2.json");
        write(own.clone());
        let start = || load_default_identity_for_daemon(state, false).unwrap().1;
        assert_eq!(start(), "work");
        assert!(send("work").exists() && own.exists() && !send("default").exists());
        // From then on that's the other's own.
        write(send("default"));
        assert_eq!(start(), "work");
        assert!(send("work").exists() && send("default").exists());
    }
}
