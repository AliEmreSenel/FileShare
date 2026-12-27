//! What the page asks of the app: [`fileshare_app::App`], and what only the
//! desktop and phone apps have (pickers, share sheets, opening files).

use fileshare_app::{local_paths, App, BackendMode};
use fileshare_core::{
    store::{PeerEntry, Status},
    wire::Role,
};
use fileshare_ipc::Backend;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};
use tauri::State;

/// Everything behind the page, testable without a webview.
pub struct BackendService {
    app: App,
    pending_deep_links: Mutex<Vec<String>>,
    pending_shared_paths: Mutex<Vec<String>>,
    /// Where phone share sheets stage shared items (see [`crate::share`]).
    share_inbox: RwLock<Option<PathBuf>>,
    /// iOS: the temporary directory the document picker leaves its copies
    /// in (see [`crate::picked`]).
    picker_tmp: Option<PathBuf>,
}

impl std::ops::Deref for BackendService {
    type Target = App;
    fn deref(&self) -> &App {
        &self.app
    }
}

impl BackendService {
    pub fn new(
        backend: Arc<dyn Backend>,
        mode: BackendMode,
        state_dir: PathBuf,
        download_dir: PathBuf,
    ) -> Self {
        Self {
            app: App::new(backend, mode, state_dir, download_dir),
            pending_deep_links: Mutex::new(Vec::new()),
            pending_shared_paths: Mutex::new(Vec::new()),
            share_inbox: RwLock::new(None),
            picker_tmp: cfg!(target_os = "ios").then(std::env::temp_dir),
        }
    }

    /// [`App::call`], with what phones need around it.
    pub async fn call(
        &self,
        name: &str,
        mut args: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        if let (true, Some(paths)) = (name == "send_files", args.get_mut("paths")) {
            let picked = serde_json::from_value(paths.take()).map_err(|e| e.to_string())?;
            *paths = self.claim_picked(picked).into();
        }
        let result = self.app.call(name, args).await?;
        if name == "list_peers" {
            self.offer_share_targets(&result);
        }
        Ok(result)
    }

    /// Tell the share sheet who there is to share with.
    fn offer_share_targets(&self, peers: &serde_json::Value) {
        let Some(inbox) = self.share_inbox.read().unwrap().clone() else {
            return;
        };
        let Ok(peers) = serde_json::from_value::<Vec<PeerEntry>>(peers.clone()) else {
            return;
        };
        // Anyone can connect, and call themselves what they like.
        let known = |p: &&PeerEntry| p.peer.is_some() && !p.blocked && !p.is_stranger();
        let mut recent: Vec<&PeerEntry> = peers.iter().filter(known).collect();
        recent.sort_by_key(|p| std::cmp::Reverse((p.verified, p.last_seen)));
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

    #[cfg(test)]
    fn with_picker_tmp(mut self, tmp: PathBuf) -> Self {
        self.picker_tmp = Some(tmp);
        self
    }

    fn picked_dir(&self) -> PathBuf {
        self.state_dir().join("picked")
    }

    /// Pick files (or a folder) to send from where they are, on iOS. `Err`
    /// when this platform has no such picker: use the dialog plugin then.
    pub async fn pick_in_place(&self, directory: bool) -> Result<Option<Vec<String>>, String> {
        let Some(grants) = crate::in_place::pick(directory).await? else {
            return Ok(None);
        };
        let dir = access_dir(self.state_dir());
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
        let dir = access_dir(self.state_dir());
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
        let access = access_dir(self.state_dir());
        if !root.is_dir() && !access.is_dir() {
            return;
        }
        // What one that doesn't run (yet) sends isn't listed.
        let identities = self.backend().call_ext("identities.list", Value::Null);
        let running = |all: Value| {
            let all = all["identities"].as_array().cloned();
            all.is_some_and(|all| all.iter().all(|i| i["running"] == true))
        };
        if !identities.await.is_ok_and(running) {
            return;
        }
        let Ok(mut all) = self.list_transfers().await else {
            return;
        };
        // One that ended otherwise can be tried again.
        all.retain(|t| t.role == Role::Sender && t.status != Status::Completed);
        let mut sources: Vec<PathBuf> = Vec::new();
        for t in all {
            // What isn't known to be needed would be removed.
            let Ok(t) = self.backend().whole(t).await else {
                return;
            };
            sources.extend(t.parts.into_iter().flat_map(|p| p.picked));
            sources.extend(t.files.into_iter().filter_map(|f| f.destination));
        }
        let batches = sources
            .iter()
            .filter_map(|p| crate::picked::batch_of(p, &root))
            .collect();
        crate::picked::prune(&root, &batches, crate::picked::UNUSED_MAX_AGE);
        let in_use = |p: &Path| sources.iter().any(|s| s.starts_with(p));
        crate::in_place::prune(&access, in_use, crate::in_place::UNUSED_MAX_AGE);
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

    /// Set the directory phone share sheets copy shared items into.
    pub fn set_share_inbox(&self, inbox: Option<PathBuf>) {
        crate::share::prune_staging(&self.share_staging_dir());
        *self.share_inbox.write().unwrap() = inbox;
    }

    fn share_staging_dir(&self) -> PathBuf {
        self.state_dir().join("shared")
    }

    /// Everything shared with the app since the last call: launcher
    /// arguments first, then finished share-sheet batches.
    pub fn take_pending_share(&self) -> Vec<crate::share::SharedBatch> {
        let mut out = Vec::new();
        let args = std::mem::take(&mut *self.pending_shared_paths.lock().unwrap());
        if !args.is_empty() {
            out.push(crate::share::SharedBatch {
                failed: 0,
                paths: args,
                to: None,
            });
        }
        if let Some(inbox) = self.share_inbox.read().unwrap().clone() {
            out.extend(crate::share::drain_inbox(&inbox, &self.share_staging_dir()));
        }
        out
    }
}

pub struct AppState(pub Arc<BackendService>);

/// Everything that isn't special to this app.
#[tauri::command]
pub async fn call(
    state: State<'_, AppState>,
    name: String,
    args: serde_json::Value,
) -> Result<serde_json::Value, String> {
    state.0.call(&name, args).await
}

/// Open a received file with its usual app.
#[tauri::command]
pub async fn open_path(state: State<'_, AppState>, id: String, path: String) -> Result<(), String> {
    let path = state.0.received_path(id, path).await?;
    crate::reveal::open(&path)
}

/// Show a received file in the file manager.
#[tauri::command]
pub async fn reveal_path(
    state: State<'_, AppState>,
    id: String,
    path: String,
) -> Result<(), String> {
    let path = state.0.received_path(id, path).await?;
    crate::reveal::reveal(&path)
}

/// How many bytes fit into a folder, which may have to be made first. Nothing if
/// the system doesn't say.
#[tauri::command]
pub async fn free_space(path: std::path::PathBuf) -> Option<u64> {
    let ask = move || {
        let there = path.ancestors().find(|p| p.exists())?;
        #[cfg(unix)]
        return rustix::fs::statvfs(there)
            .ok()
            .map(|s| s.f_bavail * s.f_frsize);
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
            let there: Vec<u16> = there.as_os_str().encode_wide().chain([0]).collect();
            let mut free = 0;
            let none = std::ptr::null_mut();
            // SAFETY: the path ends with a zero, and what's null isn't wanted.
            let said = unsafe { GetDiskFreeSpaceExW(there.as_ptr(), &mut free, none, none) };
            (said != 0).then_some(free)
        }
    };
    tauri::async_runtime::spawn_blocking(ask).await.ok()?
}

/// Start FileShare again: `fileshared`, to which the app connects again by itself.
/// Or all of it, if that's in the app or can't be reached.
#[tauri::command]
pub async fn restart_app(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    if state.0.mode() == fileshare_app::BackendMode::Daemon {
        if let Some(unit) = crate::backend::end(state.0.backend().as_ref()).await {
            if crate::backend::restart_daemon(unit) {
                return Ok(());
            }
        }
    }
    let _ = state;
    app.restart()
}

#[tauri::command]
pub async fn take_pending_deep_links(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.0.take_pending_deep_links())
}

#[tauri::command]
pub async fn take_pending_share(
    state: State<'_, AppState>,
) -> Result<Vec<crate::share::SharedBatch>, String> {
    Ok(state.0.take_pending_share())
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

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{
        engine::{Event, NodeBuilder, NodeConfig},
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
        alice_svc
            .send_files(bob.clone(), picked, None, None, None)
            .await
            .unwrap();
        let tx = timeout(Duration::from_secs(30), async {
            loop {
                if let Event::OfferReceived { transfer } = bob_events.recv().await.unwrap() {
                    return transfer.id.to_string();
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
        timeout(Duration::from_secs(30), async {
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
        let grants = crate::in_place::load_all(&access_dir(svc.state_dir()));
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
}
