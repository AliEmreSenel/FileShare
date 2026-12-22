//! Tauri command layer and testable [`BackendService`] wrapping [`fileshare_ipc::Backend`].

use crate::{backend::BackendMode, prefs::GuiPrefs, qr_svg::render_qr_svg};
use fileshare_core::{
    discovery::PeerRecord,
    engine::TransferSummary,
    id::PeerId,
    manifest::{safe_join, TransferId},
    store::{PeerEntry, Status},
    transport::Address,
    wire::Role,
};
use fileshare_ipc::{Backend, PeersUpdateParams, StatusResult};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};
use tauri::State;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GuiStatus {
    #[serde(flatten)]
    pub node: StatusResult,
    pub mode: BackendMode,
    pub download_dir: PathBuf,
    pub state_dir: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CodeWithQr {
    pub code: String,
    pub qr_uri: String,
    pub qr_svg: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QrPayload {
    pub uri: String,
    pub svg: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct UpdatePeerInput {
    pub peer: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub verified: Option<bool>,
    #[serde(default)]
    pub auto_accept: Option<bool>,
    /// Outer `Option`: omitted vs provided; inner `Option`: clear (`null`) vs set path.
    #[serde(default)]
    pub dest_dir: Option<Option<String>>,
    /// Outer `Option`: omitted vs provided; inner `Option`: clear (`null`) vs set identity slug.
    #[serde(default)]
    pub preferred_identity: Option<Option<String>>,
    /// Speed limits for this device (bytes per second; absent = unchanged).
    #[serde(default)]
    pub limits: Option<fileshare_core::store::RateLimits>,
}

/// Paths from the UI as local paths. File pickers on phones return
/// `file://` URLs rather than paths.
pub fn local_paths(paths: Vec<String>) -> Vec<PathBuf> {
    paths
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .map(|p| {
            if p.starts_with("file://") {
                if let Ok(path) = url::Url::parse(&p)
                    .and_then(|u| u.to_file_path().map_err(|_| url::ParseError::EmptyHost))
                {
                    return path;
                }
            }
            PathBuf::from(p)
        })
        .collect()
}

/// Core application service backing all Tauri commands and testable without a webview.
pub struct BackendService {
    backend: Arc<dyn Backend>,
    mode: BackendMode,
    prefs: Arc<RwLock<GuiPrefs>>,
    prefs_path: PathBuf,
    state_dir: PathBuf,
    download_dir: RwLock<PathBuf>,
    pending_deep_links: Mutex<Vec<String>>,
    pending_shared_paths: Mutex<Vec<String>>,
    /// Where phone share sheets stage shared items (see [`crate::share`]).
    share_inbox: RwLock<Option<PathBuf>>,
    /// iOS: the temporary directory the document picker leaves its copies
    /// in (see [`crate::picked`]).
    picker_tmp: Option<PathBuf>,
}

impl BackendService {
    pub fn new(
        backend: Arc<dyn Backend>,
        mode: BackendMode,
        state_dir: PathBuf,
        download_dir: PathBuf,
    ) -> Self {
        let prefs_path = state_dir.join("gui-prefs.toml");
        let prefs = GuiPrefs::load_or_default(&prefs_path);
        Self {
            backend,
            mode,
            prefs: Arc::new(RwLock::new(prefs)),
            prefs_path,
            state_dir,
            download_dir: RwLock::new(download_dir),
            pending_deep_links: Mutex::new(Vec::new()),
            pending_shared_paths: Mutex::new(Vec::new()),
            share_inbox: RwLock::new(None),
            picker_tmp: cfg!(target_os = "ios").then(std::env::temp_dir),
        }
    }

    #[cfg(test)]
    fn with_picker_tmp(mut self, tmp: PathBuf) -> Self {
        self.picker_tmp = Some(tmp);
        self
    }

    fn picked_dir(&self) -> PathBuf {
        self.state_dir.join("picked")
    }

    /// Pick files (or a folder) to send from where they are, on iOS. `Err`
    /// when this platform has no such picker: use the dialog plugin then.
    pub async fn pick_in_place(&self, directory: bool) -> Result<Option<Vec<String>>, String> {
        let Some(grants) = crate::in_place::pick(directory).await? else {
            return Ok(None);
        };
        let dir = access_dir(&self.state_dir);
        for g in &grants {
            if let Err(e) = crate::in_place::save(&dir, g) {
                tracing::warn!("cannot remember access to {}: {e}", g.path.display());
            }
        }
        Ok(Some(
            grants
                .into_iter()
                .map(|g| g.path.display().to_string())
                .collect(),
        ))
    }

    /// Files dragged onto the app on iOS or Android, as the shell hands them
    /// to the page: remember access to the ones read in place, keep the
    /// copies in the app's own storage. Returns the paths to send.
    pub fn take_dropped(&self, items: Vec<DroppedItem>) -> Vec<String> {
        let dir = access_dir(&self.state_dir);
        let mut paths = Vec::with_capacity(items.len());
        for item in items {
            let path = PathBuf::from(&item.path);
            if let Some(bookmark) = item.bookmark.filter(|b| !b.is_empty()) {
                let grant = crate::in_place::Grant {
                    path: path.clone(),
                    bookmark,
                };
                if let Err(e) = crate::in_place::save(&dir, &grant) {
                    tracing::warn!("cannot remember access to {}: {e}", path.display());
                }
            }
            paths.push(path);
        }
        crate::picked::claim_dropped(paths, &self.picked_dir())
            .into_iter()
            .map(|p| p.display().to_string())
            .collect()
    }

    /// Take the document picker's copies among `paths` into the app's own
    /// storage before iOS deletes them. Call right after picking.
    pub fn claim_picked(&self, paths: Vec<String>) -> Vec<String> {
        self.claim(local_paths(paths))
            .into_iter()
            .map(|p| p.display().to_string())
            .collect()
    }

    fn claim(&self, paths: Vec<PathBuf>) -> Vec<PathBuf> {
        match &self.picker_tmp {
            Some(tmp) => crate::picked::claim(paths, tmp, &self.picked_dir()),
            None => paths,
        }
    }

    /// Remove picked copies, and forget access to files sent in place, that
    /// no unfinished send reads any more.
    pub async fn prune_picked(&self) {
        let root = self.picked_dir();
        let access = access_dir(&self.state_dir);
        if !root.is_dir() && !access.is_dir() {
            return;
        }
        let Ok(all) = self.list_transfers().await else {
            return;
        };
        // A failed send keeps its files: it can be retried.
        let sources: Vec<PathBuf> = all
            .iter()
            .filter(|t| t.role == Role::Sender)
            .filter(|t| {
                !matches!(
                    t.status,
                    Status::Completed | Status::Cancelled { .. } | Status::Rejected { .. }
                )
            })
            .flat_map(|t| t.files.iter().filter_map(|f| f.destination.clone()))
            .collect();
        let batches = sources
            .iter()
            .filter_map(|p| crate::picked::batch_of(p, &root))
            .collect();
        crate::picked::prune(&root, &batches, crate::picked::UNUSED_MAX_AGE);
        let in_use = |p: &Path| sources.iter().any(|s| s.starts_with(p));
        crate::in_place::prune(&access, in_use, crate::in_place::UNUSED_MAX_AGE);
    }

    pub fn backend(&self) -> &Arc<dyn Backend> {
        &self.backend
    }

    pub fn mode(&self) -> BackendMode {
        self.mode
    }

    /// On Linux a separate `fileshared` shows notifications itself.
    fn daemon_notifies(&self) -> bool {
        cfg!(target_os = "linux") && self.mode == BackendMode::Daemon
    }

    pub fn should_notify_offer(&self) -> bool {
        !self.daemon_notifies() && self.prefs.read().unwrap().notify_offers
    }

    pub fn should_notify_completion(&self) -> bool {
        !self.daemon_notifies() && self.prefs.read().unwrap().notify_completions
    }

    /// Older versions hid removed contacts and kept the mailbox switch in
    /// the app's own preferences. Hand both to the daemon, once.
    pub async fn migrate_gui_prefs(&self) {
        // Turned off before the daemon showed notifications itself.
        self.share_notify_switches(false).await;
        let (hidden, mailbox) = {
            let prefs = self.prefs.read().unwrap();
            (prefs.hidden_peers.clone(), prefs.mailbox_opt_in)
        };
        if hidden.is_empty() && !mailbox {
            return;
        }
        for peer in &hidden {
            if let Ok(id) = peer.parse::<PeerId>() {
                if let Err(e) = self.backend.peers_remove(id).await {
                    tracing::debug!(%peer, "removing a hidden contact: {e}");
                }
            }
        }
        if mailbox {
            if let Err(e) = self
                .backend
                .config_set("mailbox.enabled".into(), serde_json::Value::Bool(true))
                .await
            {
                tracing::warn!("could not turn on offline delivery: {e}");
                return;
            }
        }
        let mut prefs = self.prefs.write().unwrap();
        prefs.hidden_peers.clear();
        prefs.mailbox_opt_in = false;
        let _ = prefs.save(&self.prefs_path);
    }

    pub fn push_deep_link(&self, uri: String) {
        let mut q = self.pending_deep_links.lock().unwrap();
        if !q.contains(&uri) {
            q.push(uri);
        }
    }

    pub fn take_pending_deep_links(&self) -> Vec<String> {
        let mut q = self.pending_deep_links.lock().unwrap();
        std::mem::take(&mut *q)
    }

    pub fn push_shared_paths(&self, paths: Vec<String>) {
        let mut q = self.pending_shared_paths.lock().unwrap();
        q.extend(paths);
    }

    pub fn take_pending_shared_paths(&self) -> Vec<String> {
        self.take_pending_share()
            .into_iter()
            .flat_map(|b| b.paths)
            .collect()
    }

    /// Set the directory phone share sheets copy shared items into.
    pub fn set_share_inbox(&self, inbox: Option<PathBuf>) {
        crate::share::prune_staging(&self.share_staging_dir());
        *self.share_inbox.write().unwrap() = inbox;
    }

    fn share_staging_dir(&self) -> PathBuf {
        self.state_dir.join("shared")
    }

    /// Everything shared with the app since the last call: launcher
    /// arguments first, then finished share-sheet batches.
    pub fn take_pending_share(&self) -> Vec<crate::share::SharedBatch> {
        let mut out = Vec::new();
        let args = std::mem::take(&mut *self.pending_shared_paths.lock().unwrap());
        if !args.is_empty() {
            out.push(crate::share::SharedBatch {
                paths: args,
                to: None,
            });
        }
        if let Some(inbox) = self.share_inbox.read().unwrap().clone() {
            out.extend(crate::share::drain_inbox(&inbox, &self.share_staging_dir()));
        }
        out
    }

    pub async fn get_status(&self) -> Result<GuiStatus, String> {
        let node = self.backend.status().await.map_err(|e| e.to_string())?;
        let dl = self.effective_download_dir().await;
        Ok(GuiStatus {
            node,
            mode: self.mode,
            download_dir: dl,
            state_dir: self.state_dir.clone(),
        })
    }

    async fn effective_download_dir(&self) -> PathBuf {
        if let Ok(cfg) = self
            .backend
            .config_get(Some("node.download_dir".into()))
            .await
        {
            if let Some(s) = cfg.get("node.download_dir").and_then(|v| v.as_str()) {
                if !s.is_empty() {
                    let p = PathBuf::from(s);
                    *self.download_dir.write().unwrap() = p.clone();
                    return p;
                }
            }
        }
        self.download_dir.read().unwrap().clone()
    }

    pub async fn list_transfers(&self) -> Result<Vec<TransferSummary>, String> {
        self.backend
            .transfers_list()
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn transfer_map(
        &self,
        id: String,
    ) -> Result<fileshare_core::engine::TransferMap, String> {
        let tid = parse_transfer_id(&id)?;
        self.backend
            .transfers_map(tid)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn get_transfer(&self, id: String) -> Result<TransferSummary, String> {
        let tid = parse_transfer_id(&id)?;
        self.backend
            .transfers_get(tid)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn send_files(
        &self,
        to: String,
        paths: Vec<String>,
        message: Option<String>,
    ) -> Result<String, String> {
        self.send_files_as(to, paths, message, None).await
    }

    pub async fn send_files_as(
        &self,
        to: String,
        paths: Vec<String>,
        message: Option<String>,
        from_identity: Option<String>,
    ) -> Result<String, String> {
        let cleaned_paths = self.claim(local_paths(paths));
        if cleaned_paths.is_empty() {
            return Err("Select at least one file or folder to send.".to_string());
        }
        let msg = message
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty());

        let id = self
            .backend
            .send_as(to, cleaned_paths, msg, from_identity)
            .await
            .map_err(|e| e.to_string())?;
        Ok(id.to_string())
    }

    pub async fn accept_transfer(
        &self,
        id: String,
        files: Option<Vec<u32>>,
        dest_dir: Option<String>,
    ) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        let dir = dest_dir
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        self.backend
            .accept(tid, files, dir)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn reject_transfer(&self, id: String, reason: Option<String>) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend
            .reject(tid, reason)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn pause_transfer(&self, id: String) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend.pause(tid).await.map_err(|e| e.to_string())
    }

    pub async fn resume_transfer(&self, id: String) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend.resume(tid).await.map_err(|e| e.to_string())
    }

    pub async fn set_transfer_limit(&self, id: String, limit: Option<u64>) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend
            .transfers_set_limit(tid, limit.filter(|&l| l > 0))
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn set_file_priority(
        &self,
        id: String,
        files: Vec<u32>,
        priority: fileshare_core::store::FilePriority,
    ) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend
            .transfers_set_priority(tid, files, priority)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn allow_metered(&self, id: String, allow: bool) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend
            .transfers_allow_metered(tid, allow)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn activity(
        &self,
        seconds: usize,
    ) -> Result<fileshare_core::engine::activity::ActivitySnapshot, String> {
        self.backend
            .activity(seconds)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn retry_transfer(&self, id: String) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend.retry(tid).await.map_err(|e| e.to_string())
    }

    pub async fn cancel_transfer(&self, id: String, reason: Option<String>) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend
            .cancel(tid, reason)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn remove_transfer(&self, id: String) -> Result<(), String> {
        let tid = parse_transfer_id(&id)?;
        self.backend.remove(tid).await.map_err(|e| e.to_string())
    }

    pub async fn list_peers(&self) -> Result<Vec<PeerEntry>, String> {
        let peers = self.backend.peers_list().await.map_err(|e| e.to_string())?;
        if let Some(inbox) = self.share_inbox.read().unwrap().clone() {
            let mut recent: Vec<&PeerEntry> = peers
                .iter()
                .filter(|p| p.peer.is_some() && !p.blocked)
                .collect();
            recent.sort_by_key(|a| std::cmp::Reverse(a.last_seen));
            let targets: Vec<crate::share::ShareTarget> = recent
                .into_iter()
                .filter_map(|p| {
                    let id = p.peer?.to_string();
                    let name = p
                        .name
                        .clone()
                        .unwrap_or_else(|| id.chars().take(8).collect());
                    Some(crate::share::ShareTarget {
                        key: format!("dev:{id}"),
                        name,
                    })
                })
                .collect();
            crate::share::write_share_targets(&inbox, &targets);
        }
        Ok(peers)
    }

    pub async fn list_nearby_peers(&self) -> Result<Vec<PeerRecord>, String> {
        self.backend.peers_nearby().await.map_err(|e| e.to_string())
    }

    pub async fn update_peer(&self, input: UpdatePeerInput) -> Result<(), String> {
        let peer = parse_peer_id(&input.peer)?;
        let dest_dir = input.dest_dir.map(|inner| {
            inner
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });
        let params = PeersUpdateParams {
            peer,
            name: input.name,
            verified: input.verified,
            auto_accept: input.auto_accept,
            dest_dir,
            preferred_identity: input.preferred_identity,
            limits: input.limits,
        };
        self.backend
            .peers_update(params)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn add_peer(
        &self,
        peer: String,
        addresses: Vec<String>,
        name: Option<String>,
    ) -> Result<(), String> {
        let peer_id = parse_peer_id(&peer)?;
        let parsed_addrs: Vec<Address> = addresses
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .map(Address::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        self.backend
            .peers_add(peer_id, parsed_addrs, name)
            .await
            .map_err(|e| e.to_string())
    }

    /// Forget a contact, with its name, trust and settings. It shows up again
    /// as a new device if it gets in touch; [`Self::block_peer`] stops that.
    pub async fn remove_peer(&self, peer: String) -> Result<(), String> {
        let peer_id = parse_peer_id(&peer)?;
        self.backend
            .peers_remove(peer_id)
            .await
            .map_err(|e| e.to_string())
    }

    /// Block or unblock a device: a blocked one can't connect or send.
    pub async fn block_peer(&self, peer: String, blocked: bool) -> Result<(), String> {
        let peer_id = parse_peer_id(&peer)?;
        self.backend
            .peers_block(peer_id, blocked)
            .await
            .map_err(|e| e.to_string())
    }

    /// Withdraw a pairing code nobody used.
    pub async fn revoke_code(&self, code: String) -> Result<(), String> {
        self.backend
            .code_revoke(code)
            .await
            .map_err(|e| e.to_string())
    }

    /// A file this device received, or the folder holding one: the only
    /// paths the page may open or show.
    pub async fn received_path(&self, path: &str) -> Result<PathBuf, String> {
        let path = PathBuf::from(path);
        let all = self.list_transfers().await?;
        let ours = all.iter().filter(|t| t.role == Role::Receiver).any(|t| {
            t.files
                .iter()
                .any(|f| f.complete && f.destination.as_deref() == Some(path.as_path()))
        });
        if !ours {
            return Err("FileShare only opens files it received.".into());
        }
        if !path.exists() {
            return Err(format!("{} was moved or deleted.", path.display()));
        }
        Ok(path)
    }

    pub async fn peer_sas(&self, peer: String) -> Result<String, String> {
        let peer_id = parse_peer_id(&peer)?;
        let status = self.backend.status().await.map_err(|e| e.to_string())?;
        Ok(PeerId::sas(&status.peer_id, &peer_id))
    }

    pub async fn create_code(&self, ttl_secs: Option<u64>) -> Result<CodeWithQr, String> {
        let res = self
            .backend
            .code_create(ttl_secs)
            .await
            .map_err(|e| e.to_string())?;
        let qr_svg = render_qr_svg(&res.qr_uri)?;
        Ok(CodeWithQr {
            code: res.code,
            qr_uri: res.qr_uri,
            qr_svg,
        })
    }

    pub async fn pair_code(&self, code: String) -> Result<String, String> {
        let peer = self
            .backend
            .code_pair(code)
            .await
            .map_err(|e| e.to_string())?;
        let s = peer.to_string();
        Ok(s)
    }

    pub async fn my_qr(&self) -> Result<QrPayload, String> {
        let uri = self.backend.qr_mine().await.map_err(|e| e.to_string())?;
        let svg = render_qr_svg(&uri)?;
        Ok(QrPayload { uri, svg })
    }

    pub async fn import_qr(&self, uri: String) -> Result<String, String> {
        let peer = self
            .backend
            .qr_import(uri)
            .await
            .map_err(|e| e.to_string())?;
        let s = peer.to_string();
        Ok(s)
    }

    pub async fn get_config(&self) -> Result<serde_json::Value, String> {
        let mut cfg = self
            .backend
            .config_get(None)
            .await
            .map_err(|e| e.to_string())?;
        self.merge_prefs_into_config(&mut cfg);
        Ok(cfg)
    }

    pub async fn set_config(
        &self,
        key: String,
        value: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        if let Some(gui_key) = key.strip_prefix("gui.") {
            {
                let mut prefs = self.prefs.write().unwrap();
                match gui_key {
                    "notify_offers" => {
                        prefs.notify_offers = value
                            .as_bool()
                            .ok_or_else(|| "notify_offers must be boolean".to_string())?;
                    }
                    "notify_completions" => {
                        prefs.notify_completions = value
                            .as_bool()
                            .ok_or_else(|| "notify_completions must be boolean".to_string())?;
                    }
                    other => return Err(format!("unknown gui preference {other:?}")),
                }
                prefs.save(&self.prefs_path)?;
            }
            self.share_notify_switches(true).await;
            return self.get_config().await;
        }

        let mut updated = self
            .backend
            .config_set(key.clone(), value.clone())
            .await
            .map_err(|e| e.to_string())?;
        if key == "node.download_dir" {
            if let Some(s) = value.as_str() {
                *self.download_dir.write().unwrap() = PathBuf::from(s);
            }
        }
        self.merge_prefs_into_config(&mut updated);
        Ok(updated)
    }

    /// Tell the daemon, which may show notifications itself, about the app's
    /// switches; those that are on only if `all`.
    async fn share_notify_switches(&self, all: bool) {
        let switches = {
            let prefs = self.prefs.read().unwrap();
            [
                ("node.notify_offers", prefs.notify_offers),
                ("node.notify_transfers", prefs.notify_completions),
            ]
        };
        for (key, on) in switches.into_iter().filter(|(_, on)| all || !on) {
            if let Err(e) = self.backend.config_set(key.into(), on.into()).await {
                tracing::debug!("the daemon doesn't know {key}: {e}");
            }
        }
    }

    fn merge_prefs_into_config(&self, cfg: &mut serde_json::Value) {
        let prefs = self.prefs.read().unwrap();
        if let Some(root) = cfg.as_object_mut() {
            root.insert(
                "gui".to_string(),
                serde_json::json!({
                    "notify_offers": prefs.notify_offers,
                    "notify_completions": prefs.notify_completions,
                }),
            );
        }
    }

    pub fn preview_offer_paths(
        &self,
        dest_dir: &str,
        rel_paths: &[String],
    ) -> Result<Vec<String>, String> {
        let base = Path::new(dest_dir.trim());
        rel_paths
            .iter()
            .map(|rel| {
                safe_join(base, rel)
                    .map(|p| p.display().to_string())
                    .map_err(|e| e.to_string())
            })
            .collect()
    }
}

fn parse_transfer_id(s: &str) -> Result<TransferId, String> {
    s.trim()
        .parse::<TransferId>()
        .map_err(|e| format!("invalid transfer id: {e}"))
}

fn parse_peer_id(s: &str) -> Result<PeerId, String> {
    s.trim()
        .parse::<PeerId>()
        .map_err(|e| format!("invalid peer id: {e}"))
}

pub struct AppState(pub Arc<BackendService>);

// ---------------------------------------------------------------------------
// Tauri IPC commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> Result<GuiStatus, String> {
    state.0.get_status().await
}

#[tauri::command]
pub async fn list_transfers(state: State<'_, AppState>) -> Result<Vec<TransferSummary>, String> {
    state.0.list_transfers().await
}

#[tauri::command]
pub async fn transfer_map(
    state: State<'_, AppState>,
    id: String,
) -> Result<fileshare_core::engine::TransferMap, String> {
    state.0.transfer_map(id).await
}

#[tauri::command]
pub async fn get_transfer(
    state: State<'_, AppState>,
    id: String,
) -> Result<TransferSummary, String> {
    state.0.get_transfer(id).await
}

#[tauri::command]
pub async fn send_files(
    state: State<'_, AppState>,
    to: String,
    paths: Vec<String>,
    message: Option<String>,
    from_identity: Option<String>,
) -> Result<String, String> {
    state
        .0
        .send_files_as(to, paths, message, from_identity)
        .await
}

#[tauri::command]
pub async fn accept_transfer(
    state: State<'_, AppState>,
    id: String,
    files: Option<Vec<u32>>,
    dest_dir: Option<String>,
) -> Result<(), String> {
    state.0.accept_transfer(id, files, dest_dir).await
}

#[tauri::command]
pub async fn reject_transfer(
    state: State<'_, AppState>,
    id: String,
    reason: Option<String>,
) -> Result<(), String> {
    state.0.reject_transfer(id, reason).await
}

#[tauri::command]
pub async fn pause_transfer(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.0.pause_transfer(id).await
}

#[tauri::command]
pub async fn resume_transfer(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.0.resume_transfer(id).await
}

#[tauri::command]
pub async fn set_transfer_limit(
    state: State<'_, AppState>,
    id: String,
    limit: Option<u64>,
) -> Result<(), String> {
    state.0.set_transfer_limit(id, limit).await
}

#[tauri::command]
pub async fn set_file_priority(
    state: State<'_, AppState>,
    id: String,
    files: Vec<u32>,
    priority: fileshare_core::store::FilePriority,
) -> Result<(), String> {
    state.0.set_file_priority(id, files, priority).await
}

#[tauri::command]
pub async fn allow_metered(
    state: State<'_, AppState>,
    id: String,
    allow: bool,
) -> Result<(), String> {
    state.0.allow_metered(id, allow).await
}

/// Network and disk use, one sample per second, for the activity monitor.
#[tauri::command]
pub async fn get_activity(
    state: State<'_, AppState>,
    seconds: usize,
) -> Result<fileshare_core::engine::activity::ActivitySnapshot, String> {
    state.0.activity(seconds).await
}

#[tauri::command]
pub async fn retry_transfer(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.0.retry_transfer(id).await
}

#[tauri::command]
pub async fn cancel_transfer(
    state: State<'_, AppState>,
    id: String,
    reason: Option<String>,
) -> Result<(), String> {
    state.0.cancel_transfer(id, reason).await
}

#[tauri::command]
pub async fn remove_transfer(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.0.remove_transfer(id).await
}

#[tauri::command]
pub async fn list_peers(state: State<'_, AppState>) -> Result<Vec<PeerEntry>, String> {
    state.0.list_peers().await
}

#[tauri::command]
pub async fn list_nearby_peers(state: State<'_, AppState>) -> Result<Vec<PeerRecord>, String> {
    state.0.list_nearby_peers().await
}

#[tauri::command]
pub async fn update_peer(state: State<'_, AppState>, input: UpdatePeerInput) -> Result<(), String> {
    state.0.update_peer(input).await
}

#[tauri::command]
pub async fn add_peer(
    state: State<'_, AppState>,
    peer: String,
    addresses: Vec<String>,
    name: Option<String>,
) -> Result<(), String> {
    state.0.add_peer(peer, addresses, name).await
}

#[tauri::command]
pub async fn remove_peer(state: State<'_, AppState>, peer: String) -> Result<(), String> {
    state.0.remove_peer(peer).await
}

#[tauri::command]
pub async fn block_peer(
    state: State<'_, AppState>,
    peer: String,
    blocked: bool,
) -> Result<(), String> {
    state.0.block_peer(peer, blocked).await
}

#[tauri::command]
pub async fn revoke_code(state: State<'_, AppState>, code: String) -> Result<(), String> {
    state.0.revoke_code(code).await
}

/// Open a received file with its usual app.
#[tauri::command]
pub async fn open_path(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let path = state.0.received_path(&path).await?;
    crate::reveal::open(&path)
}

/// Show a received file in the file manager.
#[tauri::command]
pub async fn reveal_path(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let path = state.0.received_path(&path).await?;
    crate::reveal::reveal(&path)
}

/// Start the app again, which starts or reconnects to `fileshared`.
#[tauri::command]
pub fn restart_app(app: tauri::AppHandle) {
    app.restart();
}

#[tauri::command]
pub async fn peer_sas(state: State<'_, AppState>, peer: String) -> Result<String, String> {
    state.0.peer_sas(peer).await
}

#[tauri::command]
pub async fn create_code(
    state: State<'_, AppState>,
    ttl_secs: Option<u64>,
) -> Result<CodeWithQr, String> {
    state.0.create_code(ttl_secs).await
}

#[tauri::command]
pub async fn pair_code(state: State<'_, AppState>, code: String) -> Result<String, String> {
    state.0.pair_code(code).await
}

#[tauri::command]
pub async fn my_qr(state: State<'_, AppState>) -> Result<QrPayload, String> {
    state.0.my_qr().await
}

#[tauri::command]
pub async fn import_qr(state: State<'_, AppState>, uri: String) -> Result<String, String> {
    state.0.import_qr(uri).await
}

#[tauri::command]
pub async fn get_config(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    state.0.get_config().await
}

#[tauri::command]
pub async fn set_config(
    state: State<'_, AppState>,
    key: String,
    value: serde_json::Value,
) -> Result<serde_json::Value, String> {
    state.0.set_config(key, value).await
}

#[tauri::command]
pub async fn preview_offer_paths(
    state: State<'_, AppState>,
    dest_dir: String,
    rel_paths: Vec<String>,
) -> Result<Vec<String>, String> {
    state.0.preview_offer_paths(&dest_dir, &rel_paths)
}

#[tauri::command]
pub async fn take_pending_deep_links(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.0.take_pending_deep_links())
}

#[tauri::command]
pub async fn take_pending_shared_paths(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.0.take_pending_shared_paths())
}

/// Where access to files sent in place is remembered (see [`crate::in_place`]).
pub fn access_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("access")
}

#[tauri::command]
pub async fn pick_in_place(
    state: State<'_, AppState>,
    directory: bool,
) -> Result<Option<Vec<String>>, String> {
    state.0.pick_in_place(directory).await
}

/// One dropped file or folder: where it is and, when it is read in place on
/// iOS, the bookmark that keeps access to it.
#[derive(Debug, serde::Deserialize)]
pub struct DroppedItem {
    pub path: String,
    #[serde(default)]
    pub bookmark: Option<String>,
}

#[tauri::command]
pub async fn take_dropped(
    state: State<'_, AppState>,
    items: Vec<DroppedItem>,
) -> Result<Vec<String>, String> {
    let service = state.0.clone();
    tauri::async_runtime::spawn_blocking(move || service.take_dropped(items))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn claim_picked(
    state: State<'_, AppState>,
    paths: Vec<String>,
) -> Result<Vec<String>, String> {
    let service = state.0.clone();
    tauri::async_runtime::spawn_blocking(move || service.claim_picked(paths))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn take_pending_share(
    state: State<'_, AppState>,
) -> Result<Vec<crate::share::SharedBatch>, String> {
    Ok(state.0.take_pending_share())
}

// ---------------------------------------------------------------------------
// Command-layer tests over MemNetwork with two in-process EmbeddedBackends
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[test]
    fn own_blip_devices_are_listed_one_by_one_and_people_grouped() {
        let device = |user: &str, id: &str, name: &str, is_self: bool, fs: Option<&str>| {
            fileshare_ipc::BlipDeviceInfo {
                user_id: user.into(),
                device_id: id.into(),
                handle: format!("blip:{user}"),
                address: format!("blip://{user}/{id}"),
                contact_name: if is_self { "Me".into() } else { "Alice".into() },
                device_name: name.into(),
                online: true,
                pushable: true,
                is_contact: !is_self,
                fileshare_peer: fs.map(Into::into),
                is_self,
            }
        };
        let people = super::group_blip_devices(vec![
            device("alice", "a1", "Alice Mac", false, None),
            device("alice", "a2", "Alice Phone", false, Some("fs-alice")),
            device("me", "m1", "My iPhone", true, Some("fs-phone")),
            device("me", "m2", "My Laptop", true, None),
        ]);
        assert_eq!(people.len(), 3);
        let alice = people.iter().find(|p| p.user_id == "alice").unwrap();
        assert_eq!(alice.devices, ["Alice Mac", "Alice Phone"]);
        assert_eq!(alice.fileshare_peers, ["fs-alice"]);
        assert!(!alice.own && alice.send_to.is_none());
        let own: Vec<_> = people.iter().filter(|p| p.own).collect();
        assert_eq!(own[0].name, "My iPhone");
        assert_eq!(own[0].send_to.as_deref(), Some("blip://me/m1"));
        assert_eq!(own[0].fileshare_peers, ["fs-phone"]);
        assert_eq!(own[1].name, "My Laptop");
        assert_eq!(own[1].send_to.as_deref(), Some("blip://me/m2"));
    }

    #[cfg(unix)]
    #[test]
    fn file_urls_become_paths() {
        let got = super::local_paths(vec![
            "file:///private/var/tmp/My%20Photo.jpg".into(),
            "/home/a/b.txt".into(),
            "  ".into(),
        ]);
        assert_eq!(
            got,
            vec![
                std::path::PathBuf::from("/private/var/tmp/My Photo.jpg"),
                std::path::PathBuf::from("/home/a/b.txt")
            ]
        );
    }

    use super::*;
    use fileshare_core::{
        engine::{Event, NodeBuilder, NodeConfig},
        store::Status,
        transport::MemNetwork,
        Identity,
    };
    use fileshare_daemon::config::{DaemonConfig, DaemonConfigHandler};
    use fileshare_ipc::EmbeddedBackend;
    use std::time::Duration;
    use tokio::time::timeout;

    async fn spawn_mem_service(
        net: &MemNetwork,
        name: &str,
        root: &Path,
    ) -> (Arc<BackendService>, fileshare_core::engine::Node) {
        let state_dir = root.join(format!("{name}-state"));
        let dl_dir = root.join(format!("{name}-dl"));
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&dl_dir).unwrap();

        let id = Identity::generate();
        let mut cfg = NodeConfig::new(&state_dir, &dl_dir);
        cfg.display_name = Some(name.to_string());
        cfg.tick = Duration::from_millis(50);

        let node = NodeBuilder::new(id, cfg)
            .transport(Arc::new(net.transport(name)))
            .start()
            .await
            .unwrap();

        let mut daemon_cfg = DaemonConfig::default();
        daemon_cfg.node.display_name = Some(name.to_string());
        daemon_cfg.node.download_dir = Some(dl_dir.clone());
        let handler = Arc::new(
            DaemonConfigHandler::new(
                Arc::new(RwLock::new(daemon_cfg)),
                Some(state_dir.join("config.toml")),
            )
            .with_node(node.clone()),
        );

        let backend: Arc<dyn Backend> = Arc::new(
            EmbeddedBackend::new(node.clone())
                .with_config_handler(handler)
                .with_version("0.2.0-test"),
        );

        let svc = Arc::new(BackendService::new(
            backend,
            BackendMode::Embedded,
            state_dir,
            dl_dir,
        ));
        (svc, node)
    }

    /// iOS: a file picked in the document picker still arrives after iOS
    /// empties the picker's inbox, as it did mid-send on a phone.
    #[tokio::test]
    async fn a_picked_file_still_sends_after_ios_empties_the_picker_inbox() {
        let tmp = tempfile::tempdir().unwrap();
        let net = MemNetwork::new();
        let (alice_svc, _alice_node) = spawn_mem_service(&net, "alice", tmp.path()).await;
        let picker_tmp = tmp.path().join("ios-tmp");
        let alice_svc = Arc::new(
            Arc::into_inner(alice_svc)
                .unwrap()
                .with_picker_tmp(picker_tmp.clone()),
        );
        let (bob_svc, _bob_node) = spawn_mem_service(&net, "bob", tmp.path()).await;
        let bob = bob_svc.get_status().await.unwrap().node.peer_id.to_string();
        alice_svc
            .import_qr(bob_svc.my_qr().await.unwrap().uri)
            .await
            .unwrap();

        let inbox = picker_tmp.join("io.fileshare.mobile-Inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::write(inbox.join("Mete video.mp4"), b"a picked video").unwrap();
        // The picker hands back a percent-encoded file URL.
        let url = url::Url::from_file_path(inbox.join("Mete video.mp4"))
            .unwrap()
            .to_string();
        let picked = alice_svc.claim_picked(vec![url]);
        std::fs::remove_dir_all(&inbox).unwrap();

        let mut bob_events = bob_svc.backend().subscribe().await.unwrap();
        let tx = alice_svc
            .send_files(bob.clone(), picked, None)
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                if let Event::OfferReceived { transfer } = bob_events.recv().await.unwrap() {
                    if transfer.id.to_string() == tx {
                        return;
                    }
                }
            }
        })
        .await
        .expect("offer arrives");
        let dest = tmp.path().join("bob-got");
        bob_svc
            .accept_transfer(tx.clone(), None, Some(dest.display().to_string()))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), async {
            loop {
                if let Event::TransferUpdated { transfer } = bob_events.recv().await.unwrap() {
                    if transfer.id.to_string() == tx && transfer.status.is_terminal() {
                        assert_eq!(transfer.status, Status::Completed, "{transfer:?}");
                        return;
                    }
                }
            }
        })
        .await
        .expect("transfer completes");
        assert_eq!(
            std::fs::read(dest.join("Mete video.mp4")).unwrap(),
            b"a picked video"
        );
    }

    /// iOS/Android: a file dropped on the app is sent from where it is when
    /// the shell could open it in place (and access is remembered for the
    /// next launch); a copy the shell had to make is kept in the app.
    #[tokio::test]
    async fn dropped_files_keep_access_or_are_kept_in_the_app() {
        let tmp = tempfile::tempdir().unwrap();
        let net = MemNetwork::new();
        let (svc, _node) = spawn_mem_service(&net, "alice", tmp.path()).await;
        let in_place = tmp.path().join("Files/film.mov");
        std::fs::create_dir_all(in_place.parent().unwrap()).unwrap();
        std::fs::write(&in_place, b"film").unwrap();
        let copy = tmp
            .path()
            .join("cache")
            .join(crate::picked::DROP_DIR)
            .join("d1/IMG_1.heic");
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        std::fs::write(&copy, b"photo").unwrap();

        let paths = svc.take_dropped(vec![
            DroppedItem {
                path: in_place.display().to_string(),
                bookmark: Some("Ym9vaw==".into()),
            },
            DroppedItem {
                path: copy.display().to_string(),
                bookmark: None,
            },
        ]);

        assert_eq!(paths[0], in_place.display().to_string());
        let grants = crate::in_place::load_all(&access_dir(&svc.state_dir));
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].1.path, in_place);
        assert!(
            PathBuf::from(&paths[1]).starts_with(svc.picked_dir()),
            "{}",
            paths[1]
        );
        assert_eq!(std::fs::read(&paths[1]).unwrap(), b"photo");
        assert!(!copy.exists());
    }

    #[tokio::test]
    async fn end_to_end_command_layer_over_mem_network() {
        let tmp = tempfile::tempdir().unwrap();
        let net = MemNetwork::new();

        let (alice_svc, alice_node) = spawn_mem_service(&net, "alice", tmp.path()).await;
        let (bob_svc, bob_node) = spawn_mem_service(&net, "bob", tmp.path()).await;

        let alice_status = alice_svc.get_status().await.unwrap();
        let bob_status = bob_svc.get_status().await.unwrap();
        assert_eq!(alice_status.mode, BackendMode::Embedded);
        assert_eq!(alice_status.node.name.as_deref(), Some("alice"));

        // Alice imports Bob's QR URI (pins Bob as verified + learns mem://bob address).
        let bob_qr = bob_svc.my_qr().await.unwrap();
        assert!(bob_qr.uri.starts_with("fileshare://peer/"));
        assert!(bob_qr.svg.contains("<svg"));

        let imported_peer = alice_svc.import_qr(bob_qr.uri).await.unwrap();
        assert_eq!(imported_peer, bob_status.node.peer_id.to_string());

        // SAS matches on both sides.
        let sas_a = alice_svc
            .peer_sas(bob_status.node.peer_id.to_string())
            .await
            .unwrap();
        let sas_b = bob_svc
            .peer_sas(alice_status.node.peer_id.to_string())
            .await
            .unwrap();
        assert_eq!(sas_a, sas_b);
        assert_eq!(sas_a.split_whitespace().count(), 5);

        // Prepare two source files for Alice to send.
        let src_dir = tmp.path().join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let file1 = src_dir.join("hello.txt");
        let file2 = src_dir.join("skip.txt");
        std::fs::write(&file1, b"hello fileshare desktop").unwrap();
        std::fs::write(&file2, b"should not be accepted").unwrap();

        let mut bob_events = bob_svc.backend().subscribe().await.unwrap();

        let tx_id = alice_svc
            .send_files(
                bob_status.node.peer_id.to_string(),
                vec![file1.display().to_string(), file2.display().to_string()],
                Some("Review notes".to_string()),
            )
            .await
            .unwrap();

        // Wait for OfferReceived on Bob.
        let offer = timeout(Duration::from_secs(5), async {
            loop {
                match bob_events.recv().await.unwrap() {
                    Event::OfferReceived { transfer } => return transfer,
                    _ => continue,
                }
            }
        })
        .await
        .expect("bob receives offer");

        assert_eq!(offer.id.to_string(), tx_id);
        assert_eq!(offer.message.as_deref(), Some("Review notes"));
        assert_eq!(offer.files.len(), 2);
        assert_eq!(offer.sas, sas_b);

        // Preview safe destination paths.
        let custom_dest = tmp.path().join("bob-custom");
        let preview = bob_svc
            .preview_offer_paths(
                &custom_dest.display().to_string(),
                &[offer.files[0].path.clone()],
            )
            .unwrap();
        assert!(preview[0].ends_with("hello.txt"));

        // Bob accepts ONLY file 0 into custom_dest.
        bob_svc
            .accept_transfer(
                tx_id.clone(),
                Some(vec![0]),
                Some(custom_dest.display().to_string()),
            )
            .await
            .unwrap();

        // Wait for completion on Bob.
        timeout(Duration::from_secs(5), async {
            loop {
                match bob_events.recv().await.unwrap() {
                    Event::TransferUpdated { transfer }
                        if transfer.id.to_string() == tx_id
                            && transfer.status == Status::Completed =>
                    {
                        break;
                    }
                    _ => continue,
                }
            }
        })
        .await
        .expect("bob completes transfer");

        assert_eq!(
            std::fs::read(custom_dest.join("hello.txt")).unwrap(),
            b"hello fileshare desktop"
        );
        assert!(!custom_dest.join("skip.txt").exists());

        // Contact management: rename, auto_accept, remove.
        alice_svc
            .update_peer(UpdatePeerInput {
                peer: bob_status.node.peer_id.to_string(),
                name: Some("Bob Laptop".into()),
                verified: Some(true),
                auto_accept: Some(true),
                dest_dir: Some(Some(tmp.path().join("bob-inbox").display().to_string())),
                preferred_identity: None,
                limits: None,
            })
            .await
            .unwrap();
        let peers = alice_svc.list_peers().await.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].name.as_deref(), Some("Bob Laptop"));
        assert!(peers[0].auto_accept);

        // Only files it received can be opened from the page.
        let received = custom_dest.join("hello.txt").display().to_string();
        assert_eq!(
            bob_svc.received_path(&received).await.unwrap(),
            custom_dest.join("hello.txt")
        );
        assert!(bob_svc.received_path("/etc/passwd").await.is_err());
        assert!(
            alice_svc.received_path(&received).await.is_err(),
            "the sender didn't receive it"
        );

        alice_svc
            .remove_peer(bob_status.node.peer_id.to_string())
            .await
            .unwrap();
        assert!(
            alice_node
                .peers()
                .iter()
                .all(|p| p.peer != Some(bob_status.node.peer_id)),
            "gone from the daemon too"
        );
        assert!(alice_svc.list_peers().await.unwrap().is_empty());

        // Blocking keeps a device listed, blocked and untrusted.
        alice_svc
            .block_peer(bob_status.node.peer_id.to_string(), true)
            .await
            .unwrap();
        let peers = alice_svc.list_peers().await.unwrap();
        assert!(
            peers.len() == 1 && peers[0].blocked && !peers[0].verified && !peers[0].auto_accept
        );

        // Settings update works in embedded mode and updates live Node.
        let updated_cfg = alice_svc
            .set_config(
                "node.display_name".into(),
                serde_json::json!("Alice Studio"),
            )
            .await
            .unwrap();
        assert_eq!(updated_cfg["node"]["display_name"], "Alice Studio");
        let updated_cfg2 = alice_svc
            .set_config("mailbox.enabled".into(), serde_json::json!(true))
            .await
            .unwrap();
        assert_eq!(updated_cfg2["mailbox"]["enabled"], true);

        alice_node.shutdown();
        bob_node.shutdown();
    }

    #[tokio::test]
    async fn code_create_and_reject_flow_over_mem_network() {
        let tmp = tempfile::tempdir().unwrap();
        let net = MemNetwork::new();

        let (alice_svc, alice_node) = spawn_mem_service(&net, "alice2", tmp.path()).await;
        let (bob_svc, bob_node) = spawn_mem_service(&net, "bob2", tmp.path()).await;

        let code_res = bob_svc.create_code(Some(120)).await.unwrap();
        assert!(code_res.qr_uri.starts_with("fileshare://code/"));
        assert!(code_res.qr_svg.contains("<svg"));

        // Import Bob peer first so MemNetwork address is known without discovery backend.
        let bob_qr = bob_svc.my_qr().await.unwrap();
        let bob_id = alice_svc.import_qr(bob_qr.uri).await.unwrap();

        let f = tmp.path().join("note.txt");
        std::fs::write(&f, b"reject me").unwrap();

        let mut bob_events = bob_svc.backend().subscribe().await.unwrap();
        let tx_id = alice_svc
            .send_files(bob_id, vec![f.display().to_string()], None)
            .await
            .unwrap();

        timeout(Duration::from_secs(5), async {
            loop {
                match bob_events.recv().await.unwrap() {
                    Event::OfferReceived { transfer } if transfer.id.to_string() == tx_id => break,
                    _ => continue,
                }
            }
        })
        .await
        .expect("offer arrives");

        bob_svc
            .reject_transfer(tx_id.clone(), Some("not needed".into()))
            .await
            .unwrap();

        let summary = bob_svc.get_transfer(tx_id).await.unwrap();
        assert!(matches!(summary.status, Status::Rejected { .. }));

        alice_node.shutdown();
        bob_node.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Blip accounts (available when the backend runs the Blip extension)
// ---------------------------------------------------------------------------

/// A Blip account as the GUI shows it: one entry per person, not per device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlipPerson {
    pub user_id: String,
    pub name: String,
    pub online: bool,
    pub devices: Vec<String>,
    /// Kept in this app's contact list.
    pub saved: bool,
    /// Listed as a contact by the Blip server.
    pub blip_contact: bool,
    /// Their devices that proved they run FileShare (FileShare peer IDs):
    /// sends to them go with FileShare over Blip.
    #[serde(default)]
    pub fileshare_peers: Vec<String>,
    /// One of the user's own other devices, listed on its own: send to
    /// `send_to` (its `blip://<account>/<device>` address).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_to: Option<String>,
}

fn group_blip_devices(devices: Vec<fileshare_ipc::BlipDeviceInfo>) -> Vec<BlipPerson> {
    let mut out: Vec<BlipPerson> = Vec::new();
    for d in devices {
        let device = if !d.device_name.trim().is_empty() {
            Some(d.device_name.clone())
        } else if !d.device_id.trim().is_empty() {
            Some(d.device_id.clone())
        } else {
            None
        };
        if d.is_self {
            out.push(BlipPerson {
                user_id: d.user_id,
                name: device.unwrap_or_else(|| "My device".to_string()),
                online: d.online,
                devices: Vec::new(),
                saved: false,
                blip_contact: false,
                fileshare_peers: d.fileshare_peer.into_iter().collect(),
                own: true,
                send_to: Some(d.address),
            });
            continue;
        }
        if let Some(p) = out.iter_mut().find(|p| p.user_id == d.user_id && !p.own) {
            p.online |= d.online;
            p.blip_contact |= d.is_contact;
            if let Some(peer) = d.fileshare_peer {
                if !p.fileshare_peers.contains(&peer) {
                    p.fileshare_peers.push(peer);
                }
            }
            if let Some(device) = device {
                if !p.devices.contains(&device) {
                    p.devices.push(device);
                }
            }
            continue;
        }
        let name = [d.contact_name.trim(), d.handle.trim()]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or("Blip user")
            .to_string();
        out.push(BlipPerson {
            user_id: d.user_id,
            name,
            online: d.online,
            devices: device.into_iter().collect(),
            saved: false,
            blip_contact: d.is_contact,
            fileshare_peers: d.fileshare_peer.into_iter().collect(),
            own: false,
            send_to: None,
        });
    }
    out
}

impl BackendService {
    pub async fn blip_status(&self) -> Result<fileshare_ipc::BlipStatus, String> {
        self.backend.blip_status().await.map_err(|e| e.to_string())
    }

    pub async fn blip_request_code(&self, email: String) -> Result<(), String> {
        let email = email.trim().to_string();
        if !email.contains('@') {
            return Err("Enter the email address of your Blip account.".into());
        }
        let name = self.backend.status().await.ok().and_then(|s| s.name);
        self.backend
            .blip_login_request_code(email, name)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub async fn blip_login(&self, code: String) -> Result<fileshare_ipc::BlipStatus, String> {
        self.backend
            .blip_login_complete(code.trim().to_string())
            .await
            .map_err(|e| e.to_string())?;
        // Signalling is what makes the account usable; turn it on with the login.
        let status = self.blip_status().await?;
        if status.level == fileshare_ipc::BlipInteropLevel::Off {
            return self
                .backend
                .blip_set_level(fileshare_ipc::BlipInteropLevel::Full)
                .await
                .map_err(|e| e.to_string());
        }
        Ok(status)
    }

    pub async fn blip_logout(&self) -> Result<(), String> {
        self.backend.blip_logout().await.map_err(|e| e.to_string())
    }

    pub async fn blip_set_level(
        &self,
        level: fileshare_ipc::BlipInteropLevel,
    ) -> Result<fileshare_ipc::BlipStatus, String> {
        self.backend
            .blip_set_level(level)
            .await
            .map_err(|e| e.to_string())
    }

    /// Saved Blip contacts plus the ones the Blip server lists.
    pub async fn blip_people(&self) -> Result<Vec<BlipPerson>, String> {
        let saved = self.prefs.read().unwrap().blip_contacts.clone();
        let mut people = match self.backend.blip_contacts().await {
            Ok(devices) => group_blip_devices(devices),
            Err(_) => Vec::new(),
        };
        for p in people.iter_mut().filter(|p| !p.own) {
            if let Some(s) = saved.iter().find(|s| s.user_id == p.user_id) {
                p.saved = true;
                if !s.name.trim().is_empty() {
                    p.name = s.name.clone();
                }
            }
        }
        for s in saved {
            if !people.iter().any(|p| p.user_id == s.user_id) {
                people.push(BlipPerson {
                    user_id: s.user_id,
                    name: s.name,
                    online: false,
                    devices: Vec::new(),
                    saved: true,
                    blip_contact: false,
                    fileshare_peers: Vec::new(),
                    own: false,
                    send_to: None,
                });
            }
        }
        // Sync any locally saved contacts that aren't yet registered on the
        // Blip server so those accounts can see our devices and online status.
        for p in &people {
            if p.saved && !p.blip_contact {
                if let Err(e) = self.backend.blip_set_contact(p.user_id.clone(), true).await {
                    tracing::debug!(user_id = %p.user_id, "syncing saved Blip contact failed: {e}");
                }
            }
        }
        Ok(people)
    }

    pub async fn blip_search(&self, query: String) -> Result<Vec<BlipPerson>, String> {
        let q = query.trim().to_string();
        if q.len() < 2 {
            return Ok(Vec::new());
        }
        let devices = self
            .backend
            .blip_search(q, Some(20))
            .await
            .map_err(|e| e.to_string())?;
        let saved = self.prefs.read().unwrap().blip_contacts.clone();
        let mut people = group_blip_devices(devices);
        for p in &mut people {
            p.saved = saved.iter().any(|s| s.user_id == p.user_id);
        }
        Ok(people)
    }

    pub async fn blip_save_contact(&self, user_id: String, name: String) -> Result<(), String> {
        let user_id = user_id.trim().to_string();
        if user_id.is_empty() {
            return Err("missing Blip account id".into());
        }
        {
            let mut prefs = self.prefs.write().unwrap();
            match prefs
                .blip_contacts
                .iter_mut()
                .find(|c| c.user_id == user_id)
            {
                Some(c) => c.name = name,
                None => prefs.blip_contacts.push(crate::prefs::SavedBlipContact {
                    user_id: user_id.clone(),
                    name,
                }),
            }
            prefs.save(&self.prefs_path)?;
        }
        if let Err(e) = self.backend.blip_set_contact(user_id.clone(), true).await {
            tracing::warn!(%user_id, "adding Blip contact on server failed: {e}");
        }
        Ok(())
    }

    pub async fn blip_forget_contact(&self, user_id: String) -> Result<(), String> {
        {
            let mut prefs = self.prefs.write().unwrap();
            prefs.blip_contacts.retain(|c| c.user_id != user_id);
            prefs.save(&self.prefs_path)?;
        }
        if let Err(e) = self.backend.blip_set_contact(user_id.clone(), false).await {
            tracing::warn!(%user_id, "removing Blip contact on server failed: {e}");
        }
        Ok(())
    }

    pub async fn blip_send(&self, user_id: String, paths: Vec<String>) -> Result<String, String> {
        let paths = self.claim(local_paths(paths));
        if paths.is_empty() {
            return Err("Select at least one file or folder to send.".to_string());
        }
        self.backend
            .blip_send(user_id, paths)
            .await
            .map(|id| id.to_string())
            .map_err(|e| e.to_string())
    }

    pub async fn call_ext(
        &self,
        method: String,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.backend
            .call_ext(&method, params)
            .await
            .map_err(|e| e.to_string())
    }
}

#[tauri::command]
pub async fn call_ext(
    state: State<'_, AppState>,
    method: String,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    state.0.call_ext(method, params).await
}

#[tauri::command]
pub async fn blip_status(state: State<'_, AppState>) -> Result<fileshare_ipc::BlipStatus, String> {
    state.0.blip_status().await
}

#[tauri::command]
pub async fn blip_request_code(state: State<'_, AppState>, email: String) -> Result<(), String> {
    state.0.blip_request_code(email).await
}

#[tauri::command]
pub async fn blip_login(
    state: State<'_, AppState>,
    code: String,
) -> Result<fileshare_ipc::BlipStatus, String> {
    state.0.blip_login(code).await
}

#[tauri::command]
pub async fn blip_logout(state: State<'_, AppState>) -> Result<(), String> {
    state.0.blip_logout().await
}

#[tauri::command]
pub async fn blip_set_level(
    state: State<'_, AppState>,
    level: fileshare_ipc::BlipInteropLevel,
) -> Result<fileshare_ipc::BlipStatus, String> {
    state.0.blip_set_level(level).await
}

#[tauri::command]
pub async fn blip_people(state: State<'_, AppState>) -> Result<Vec<BlipPerson>, String> {
    state.0.blip_people().await
}

#[tauri::command]
pub async fn blip_search(
    state: State<'_, AppState>,
    query: String,
) -> Result<Vec<BlipPerson>, String> {
    state.0.blip_search(query).await
}

#[tauri::command]
pub async fn blip_save_contact(
    state: State<'_, AppState>,
    user_id: String,
    name: String,
) -> Result<(), String> {
    state.0.blip_save_contact(user_id, name).await
}

#[tauri::command]
pub async fn blip_forget_contact(
    state: State<'_, AppState>,
    user_id: String,
) -> Result<(), String> {
    state.0.blip_forget_contact(user_id).await
}

#[tauri::command]
pub async fn blip_send(
    state: State<'_, AppState>,
    user_id: String,
    paths: Vec<String>,
) -> Result<String, String> {
    state.0.blip_send(user_id, paths).await
}
