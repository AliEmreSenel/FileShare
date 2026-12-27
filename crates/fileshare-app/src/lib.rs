//! What FileShare's app does behind its page, over any [`Backend`]: in the
//! desktop and phone apps, and in a browser. The page asks by name
//! ([`App::call`]).

mod prefs;
mod qr_svg;

use fileshare_core::{
    discovery::PeerRecord,
    engine::TransferSummary,
    id::PeerId,
    manifest::{safe_join, TransferId},
    store::PeerEntry,
    transport::Address,
    wire::Role,
};
use fileshare_ipc::{Backend, Group, IpcError, PeersUpdateParams, SendParams, Sent, StatusResult};
use prefs::GuiPrefs;
use qr_svg::render_qr_svg;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

/// Whether FileShare itself runs in the app or next to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendMode {
    Daemon,
    Embedded,
}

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

pub struct App {
    backend: Arc<dyn Backend>,
    mode: BackendMode,
    prefs: RwLock<GuiPrefs>,
    prefs_path: PathBuf,
    state_dir: PathBuf,
    download_dir: RwLock<PathBuf>,
    page: Option<String>,
}

/// What the page may ask for: methods of [`App`], with their arguments by
/// name, as JavaScript writes them.
macro_rules! calls {
    ($($name:ident($($arg:ident: $type:ty),*);)*) => {
        impl App {
            pub async fn call(
                &self,
                name: &str,
                args: serde_json::Value,
            ) -> Result<serde_json::Value, String> {
                match name {
                    $(stringify!($name) => {
                        #[derive(Deserialize)]
                        #[serde(rename_all = "camelCase")]
                        struct Args { $($arg: $type),* }
                        let Args { $($arg),* } =
                            serde_json::from_value(args).map_err(|e| format!("{name}: {e}"))?;
                        let result = self.$name($($arg),*).await?;
                        serde_json::to_value(result).map_err(|e| e.to_string())
                    })*
                    _ => Err(format!("There's nothing called {name:?}.")),
                }
            }
        }
    };
}

calls! {
    get_status();
    list_transfers();
    get_transfer(id: String);
    transfer_map(id: String);
    send_files(
        to: String,
        paths: Vec<String>,
        message: Option<String>,
        from_identity: Option<String>,
        modules: Option<Vec<String>>
    );
    accept_transfer(id: String, files: Option<Vec<u32>>, dest_dir: Option<String>);
    reject_transfer(id: String, reason: Option<String>);
    pause_transfer(id: String);
    resume_transfer(id: String);
    retry_transfer(id: String);
    cancel_transfer(id: String, reason: Option<String>);
    remove_transfer(id: String);
    set_transfer_limit(id: String, limit: Option<u64>);
    set_file_priority(id: String, files: Vec<u32>, priority: fileshare_core::store::FilePriority);
    allow_metered(id: String, allow: bool);
    get_activity(seconds: usize);
    list_peers();
    list_nearby_peers();
    update_peer(input: UpdatePeerInput);
    add_peer(peer: String, addresses: Vec<String>, name: Option<String>);
    remove_peer(peer: String);
    block_peer(peer: String, blocked: bool);
    revoke_code(code: String);
    received_path(id: String, path: String);
    peer_sas(peer: String);
    create_code(ttl_secs: Option<u64>);
    pair_code(code: String);
    my_qr();
    import_qr(uri: String);
    get_config();
    set_config(key: String, value: serde_json::Value);
    preview_offer_paths(dest_dir: String, rel_paths: Vec<String>);
    call_ext(method: String, params: serde_json::Value);
}

impl App {
    pub fn new(
        backend: Arc<dyn Backend>,
        mode: BackendMode,
        state_dir: PathBuf,
        download_dir: PathBuf,
    ) -> Self {
        let prefs_path = state_dir.join("gui-prefs.toml");
        Self {
            backend,
            mode,
            prefs: RwLock::new(GuiPrefs::load_or_default(&prefs_path)),
            prefs_path,
            state_dir,
            download_dir: RwLock::new(download_dir),
            page: None,
        }
    }

    /// FileShare runs in the browser page at `page`. Codes link there: any
    /// phone's camera opens that.
    pub fn in_page(self, page: String) -> Self {
        let page = Some(page);
        Self { page, ..self }
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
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
        if !self.prefs.read().unwrap().notify_shared {
            self.share_notify_switches(false).await;
            let mut prefs = self.prefs.write().unwrap();
            prefs.notify_shared = true;
            let _ = prefs.save(&self.prefs_path);
        }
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

    /// Returns who of a group isn't sent it, and why: that would go unnoticed.
    pub async fn send_files(
        &self,
        to: String,
        paths: Vec<String>,
        message: Option<String>,
        from_identity: Option<String>,
        modules: Option<Vec<String>>,
    ) -> Result<Option<String>, String> {
        let paths = local_paths(paths);
        if paths.is_empty() {
            return Err("Select at least one file or folder to send.".to_string());
        }
        let message = message
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty());

        let what = SendParams {
            to,
            paths,
            message,
            from_identity,
            modules,
            share: None,
        };
        if what.to.starts_with(Group::SCHEME) {
            let sent = Group::send(&*self.backend, what).await;
            let sent = sent.map_err(|e| e.to_string())?;
            return Ok(Sent::missed(&sent));
        }
        let sent = self.backend.send_as(what).await;
        sent.map(|_| None).map_err(|e| e.to_string())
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

    pub async fn get_activity(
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
        self.backend.peers_list().await.map_err(|e| e.to_string())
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
            asks: None,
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

    /// A file this device received with that transfer: the only paths the page
    /// may open or show.
    pub async fn received_path(&self, id: String, path: String) -> Result<PathBuf, String> {
        let path = PathBuf::from(path);
        let mut all = self.list_transfers().await?;
        all.retain(|t| t.role == Role::Receiver);
        for t in &mut all {
            let whole = self.backend.whole(t.clone()).await;
            *t = whole.map_err(|e| e.to_string())?;
        }
        let came = |t: &&TransferSummary| {
            t.files
                .iter()
                .any(|f| f.complete && f.destination.as_deref() == Some(path.as_path()))
        };
        let Some(ours) = all.iter().filter(came).find(|t| t.id.to_string() == id) else {
            return Err("FileShare only opens files it received.".into());
        };
        // Once a file is moved away, another can come to be in its place.
        let later = |t: &TransferSummary| t.created_at > ours.created_at;
        if !path.exists() || all.iter().filter(came).any(later) {
            return Err(format!("{} was moved or deleted.", path.display()));
        }
        Ok(path)
    }

    pub async fn peer_sas(&self, peer: String) -> Result<String, String> {
        let peer_id = parse_peer_id(&peer)?;
        let err = |e: IpcError| e.to_string();
        let contacts = self.backend.peers_list().await.map_err(err)?;
        let contact = contacts.into_iter().find(|p| p.peer == Some(peer_id));
        // They know this one of the user's identities.
        let me = match contact.and_then(|p| p.preferred_identity) {
            Some(slug) => {
                let all = self
                    .backend
                    .call_ext("identities.list", serde_json::Value::Null)
                    .await;
                let all = all.map_err(err)?;
                let mut all = all["identities"].as_array().into_iter().flatten();
                let it = all.find(|i| i["slug"] == slug.as_str());
                it.and_then(|i| i["peer_id"].as_str()?.parse().ok())
            }
            None => None,
        };
        let me = match me {
            Some(me) => me,
            None => self.backend.status().await.map_err(err)?.peer_id,
        };
        Ok(PeerId::sas(&me, &peer_id))
    }

    pub async fn create_code(&self, ttl_secs: Option<u64>) -> Result<CodeWithQr, String> {
        let res = self
            .backend
            .code_create(ttl_secs)
            .await
            .map_err(|e| e.to_string())?;
        let qr_uri = match &self.page {
            // What's after the # is never sent to the server.
            Some(page) => res
                .qr_uri
                .replacen("fileshare://code/", &format!("{page}/#code="), 1)
                .replacen('?', "&", 1),
            None => res.qr_uri,
        };
        Ok(CodeWithQr {
            code: res.code,
            qr_svg: render_qr_svg(&qr_uri)?,
            qr_uri,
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

    pub async fn preview_offer_paths(
        &self,
        dest_dir: String,
        rel_paths: Vec<String>,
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

#[cfg(test)]
mod tests {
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
    ) -> (Arc<App>, fileshare_core::engine::Node) {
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

        let svc = Arc::new(App::new(backend, BackendMode::Embedded, state_dir, dl_dir));
        (svc, node)
    }

    #[cfg(unix)]
    #[test]
    fn file_urls_become_paths() {
        let got = local_paths(vec![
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

    #[tokio::test]
    async fn the_page_asks_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let net = MemNetwork::new();
        let (svc, node) = spawn_mem_service(&net, "alice", tmp.path()).await;
        let ask = |name: &'static str, args| svc.call(name, args);
        let me = ask("get_status", serde_json::json!({})).await.unwrap();
        assert_eq!(me["name"], "alice");
        let code = serde_json::json!({ "ttlSecs": 60 });
        let code = ask("create_code", code).await.unwrap();
        assert!(code["qr_svg"].as_str().unwrap().contains("<svg"));
        // Nothing is made up for what's missing.
        let e = ask("get_transfer", serde_json::json!({})).await;
        assert!(e.unwrap_err().contains("`id`"));
        assert!(ask("dance", serde_json::json!({})).await.is_err());
        node.shutdown();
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

        alice_svc
            .send_files(
                bob_status.node.peer_id.to_string(),
                vec![file1.display().to_string(), file2.display().to_string()],
                Some("Review notes".to_string()),
                None,
                None,
            )
            .await
            .unwrap();

        // Wait for OfferReceived on Bob.
        let offer = timeout(Duration::from_secs(30), async {
            loop {
                match bob_events.recv().await.unwrap() {
                    Event::OfferReceived { transfer } => return transfer,
                    _ => continue,
                }
            }
        })
        .await
        .expect("bob receives offer");

        let tx_id = offer.id.to_string();
        assert_eq!(offer.message.as_deref(), Some("Review notes"));
        assert_eq!(offer.files.len(), 2);
        assert_eq!(offer.sas, sas_b);

        // Preview safe destination paths.
        let custom_dest = tmp.path().join("bob-custom");
        let preview = bob_svc
            .preview_offer_paths(
                custom_dest.display().to_string(),
                vec![offer.files[0].path.clone()],
            )
            .await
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
        timeout(Duration::from_secs(30), async {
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
        let id = bob_svc.list_transfers().await.unwrap()[0].id.to_string();
        assert_eq!(
            bob_svc
                .received_path(id.clone(), received.clone())
                .await
                .unwrap(),
            custom_dest.join("hello.txt")
        );
        assert!(bob_svc
            .received_path(id.clone(), "/etc/passwd".into())
            .await
            .is_err());
        assert!(
            alice_svc
                .received_path(id.clone(), received.clone())
                .await
                .is_err(),
            "the sender didn't receive it"
        );
        // Also the last of many, which lists and events don't have.
        let many = tmp.path().join("many");
        std::fs::create_dir_all(&many).unwrap();
        for n in 0..=100 {
            std::fs::write(many.join(format!("{n:03}")), [n]).unwrap();
        }
        let (to, many) = (bob_status.node.peer_id, many.display().to_string());
        let sent = alice_svc.send_files(to.to_string(), vec![many], None, None, None);
        sent.await.unwrap();
        let into = tmp.path().join("bob-many");
        let last = timeout(Duration::from_secs(20), async {
            loop {
                match bob_events.recv().await.unwrap() {
                    Event::OfferReceived { transfer: t } => {
                        let into = Some(into.display().to_string());
                        let accepted = bob_svc.accept_transfer(t.id.to_string(), None, into);
                        accepted.await.unwrap();
                    }
                    Event::TransferUpdated { transfer: t }
                        if t.status == Status::Completed && t.file_count() == 101 =>
                    {
                        let last = into.join("many/100").display().to_string();
                        return bob_svc.received_path(t.id.to_string(), last).await;
                    }
                    _ => {}
                }
            }
        });
        assert_eq!(last.await.unwrap(), Ok(into.join("many/100")));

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
        alice_svc
            .send_files(bob_id, vec![f.display().to_string()], None, None, None)
            .await
            .unwrap();

        let tx_id = timeout(Duration::from_secs(30), async {
            loop {
                match bob_events.recv().await.unwrap() {
                    Event::OfferReceived { transfer } => return transfer.id.to_string(),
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
