//! Backend selection & embedded configuration support.
//!
//! On desktop, connects to `fileshared` via `IpcBackend` (auto-starting the daemon
//! if it isn't running yet) and otherwise runs the same daemon in the app.
//! On iOS and Android, always runs the daemon inside the app sandbox.
#![cfg_attr(any(target_os = "ios", target_os = "android"), allow(unused))]

use fileshare_core::{
    engine::{Node, NodeConfig},
    store::write_atomic,
};
use fileshare_ipc::{
    endpoint::default_endpoint_with_state, Backend, ConfigHandler, Endpoint, IpcBackend, IpcError,
    Result as IpcResult,
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendMode {
    Daemon,
    Embedded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BlipLevel {
    #[default]
    Off,
    Signaling,
    Full,
}

/// Mirror of `fileshare-daemon`'s `DaemonConfig` shape for embedded mode so the
/// UI can use a uniform config schema regardless of backend mode.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EmbeddedSettingsConfig {
    pub node: NodeSettingsSection,
    pub transports: TransportsSettingsSection,
    pub discovery: DiscoverySettingsSection,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeSettingsSection {
    pub display_name: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub download_dir: Option<PathBuf>,
    pub chunk_size: u32,
    pub max_inflight: usize,
    pub keep_partial_on_cancel: bool,
    pub max_sessions_per_peer: usize,
    pub compress: bool,
    pub dedup: bool,
    pub chunking: fileshare_core::engine::ChunkingMode,
}

impl Default for NodeSettingsSection {
    fn default() -> Self {
        Self {
            display_name: default_device_name(),
            state_dir: None,
            download_dir: None,
            chunk_size: 256 * 1024,
            max_inflight: 64,
            keep_partial_on_cancel: false,
            max_sessions_per_peer: 4,
            compress: true,
            dedup: true,
            chunking: fileshare_core::engine::ChunkingMode::Fixed,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportsSettingsSection {
    pub tcp: bool,
    pub tcp_bind: String,
    pub quic: bool,
    pub quic_bind: String,
    pub relay: bool,
    pub webrtc: bool,
    pub blip: bool,
}

impl Default for TransportsSettingsSection {
    fn default() -> Self {
        Self {
            tcp: true,
            tcp_bind: "0.0.0.0:0".to_string(),
            quic: false,
            quic_bind: "0.0.0.0:0".to_string(),
            relay: false,
            webrtc: false,
            blip: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscoverySettingsSection {
    pub lan: bool,
    pub rendezvous: bool,
    pub rendezvous_servers: Vec<String>,
    pub mainline: bool,
    pub kad: bool,
    pub nostr: bool,
    pub nostr_relays: Vec<String>,
    pub blip: bool,
    pub blip_level: BlipLevel,
    pub mailbox: bool,
}

impl Default for DiscoverySettingsSection {
    fn default() -> Self {
        Self {
            lan: true,
            rendezvous: false,
            rendezvous_servers: Vec::new(),
            mainline: false,
            kad: false,
            nostr: false,
            nostr_relays: Vec::new(),
            blip: false,
            blip_level: BlipLevel::Off,
            mailbox: false,
        }
    }
}

fn default_device_name() -> Option<String> {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some("My Device".to_string()))
}

impl EmbeddedSettingsConfig {
    pub fn load_or_default(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => toml::from_str(&raw).unwrap_or_default(),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> IpcResult<()> {
        let raw = toml::to_string_pretty(self)
            .map_err(|e| IpcError::Protocol(format!("failed to serialize config: {e}")))?;
        write_atomic(path, raw.as_bytes()).map_err(IpcError::from)
    }

    pub fn to_node_config(&self, state_dir: PathBuf, default_download_dir: PathBuf) -> NodeConfig {
        let dl = self
            .node
            .download_dir
            .clone()
            .unwrap_or(default_download_dir);
        let mut nc = NodeConfig::new(state_dir, dl);
        nc.display_name = self.node.display_name.clone();
        nc.chunk_size = self.node.chunk_size.clamp(
            fileshare_core::manifest::MIN_CHUNK_SIZE,
            fileshare_core::manifest::MAX_CHUNK_SIZE,
        );
        nc.max_inflight = self.node.max_inflight.max(1);
        nc.keep_partial_on_cancel = self.node.keep_partial_on_cancel;
        nc.max_sessions_per_peer = self.node.max_sessions_per_peer.max(1);
        nc.compress = self.node.compress;
        nc.dedup = self.node.dedup;
        nc.chunking = self.node.chunking;
        nc
    }
}

/// TOML-backed `ConfigHandler` for `EmbeddedBackend` that also applies
/// `display_name` and `download_dir` live to the running [`Node`].
pub struct EmbeddedConfigHandler {
    node: Node,
    cfg: Arc<RwLock<EmbeddedSettingsConfig>>,
    path: PathBuf,
    state_dir: PathBuf,
    default_download_dir: PathBuf,
}

impl EmbeddedConfigHandler {
    pub fn new(
        node: Node,
        cfg: EmbeddedSettingsConfig,
        path: PathBuf,
        state_dir: PathBuf,
        default_download_dir: PathBuf,
    ) -> Self {
        Self {
            node,
            cfg: Arc::new(RwLock::new(cfg)),
            path,
            state_dir,
            default_download_dir,
        }
    }

    fn effective_snapshot(&self, cfg: &EmbeddedSettingsConfig) -> IpcResult<serde_json::Value> {
        let mut val = serde_json::to_value(cfg)?;
        if let Some(node_obj) = val.get_mut("node").and_then(|v| v.as_object_mut()) {
            if node_obj
                .get("state_dir")
                .is_none_or(|v| v.is_null())
            {
                node_obj.insert(
                    "state_dir".to_string(),
                    serde_json::to_value(&self.state_dir)?,
                );
            }
            if node_obj
                .get("download_dir")
                .is_none_or(|v| v.is_null())
            {
                node_obj.insert(
                    "download_dir".to_string(),
                    serde_json::to_value(&self.default_download_dir)?,
                );
            }
        }
        Ok(val)
    }
}

impl ConfigHandler for EmbeddedConfigHandler {
    fn get(&self, key: Option<&str>) -> IpcResult<serde_json::Value> {
        let guard = self.cfg.read().unwrap();
        let val = self.effective_snapshot(&guard)?;
        match key {
            None => Ok(val),
            Some(k) => {
                let mut cur = &val;
                for part in k.split('.') {
                    cur = cur
                        .get(part)
                        .ok_or_else(|| IpcError::NotFound(format!("unknown config key {k:?}")))?;
                }
                Ok(serde_json::json!({ k: cur.clone() }))
            }
        }
    }

    fn set(&self, key: &str, value: serde_json::Value) -> IpcResult<serde_json::Value> {
        let mut guard = self.cfg.write().unwrap();
        let mut root = serde_json::to_value(&*guard)?;

        let parts: Vec<&str> = key.split('.').collect();
        if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
            return Err(IpcError::InvalidParams(format!("invalid config key {key:?}")));
        }

        let mut target = &mut root;
        for part in &parts[..parts.len() - 1] {
            target = target
                .get_mut(*part)
                .ok_or_else(|| IpcError::NotFound(format!("unknown config section {part:?}")))?;
        }
        let last = parts[parts.len() - 1];
        let obj = target
            .as_object_mut()
            .ok_or_else(|| IpcError::InvalidParams(format!("cannot index into {key:?}")))?;
        if !obj.contains_key(last) {
            return Err(IpcError::NotFound(format!("unknown config key {key:?}")));
        }
        obj.insert(last.to_string(), value);

        let updated: EmbeddedSettingsConfig = serde_json::from_value(root)
            .map_err(|e| IpcError::InvalidParams(format!("invalid value for {key:?}: {e}")))?;

        updated.save(&self.path)?;

        // Apply live changes supported by `Node`.
        if key == "node.display_name" {
            let node = self.node.clone();
            let name = updated.node.display_name.clone();
            tokio::spawn(async move {
                node.set_display_name(name).await;
            });
        } else if key == "node.download_dir" {
            let dir = updated
                .node
                .download_dir
                .clone()
                .unwrap_or_else(|| self.default_download_dir.clone());
            self.node.set_download_dir(dir);
        }

        let snap = self.effective_snapshot(&updated)?;
        *guard = updated;
        Ok(snap)
    }
}

pub struct ConnectedBackend {
    pub backend: Arc<dyn Backend>,
    pub mode: BackendMode,
    pub download_dir: PathBuf,
}

/// On a computer: connect to `fileshared`, starting it if it isn't running,
/// and when it can't be started, run the same daemon inside the app. Phones
/// always run it inside the app.
pub async fn connect_backend(
    state_dir: PathBuf,
    download_dir: PathBuf,
) -> Result<ConnectedBackend, String> {
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    {
        let endpoint = default_endpoint_with_state(&state_dir);
        if let Some(client) = connect_or_autostart(&endpoint).await {
            let resolved_dl = resolve_backend_download_dir(&client, &download_dir).await;
            return Ok(ConnectedBackend {
                backend: Arc::new(client),
                mode: BackendMode::Daemon,
                download_dir: resolved_dl,
            });
        }
        start_in_app(&endpoint, download_dir).await
    }
    #[cfg(any(target_os = "ios", target_os = "android"))]
    {
        start_embedded_backend(state_dir, download_dir).await
    }
}

/// A computer without a running or startable `fileshared` (it isn't
/// installed next to the app or on PATH): the full daemon, with its
/// config, relays and discovery, runs in the app and serves the usual IPC
/// endpoint, so it behaves as if `fileshared` were running.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
async fn start_in_app(endpoint: &Endpoint, download_dir: PathBuf) -> Result<ConnectedBackend, String> {
    let opts = fileshare_daemon::DaemonOptions {
        config_path: fileshare_daemon::config::default_config_path(),
        state_dir: None,
        download_dir: None,
        socket: None,
        tcp_bind: None,
        display_name: None,
        keychain: true,
    };
    match fileshare_daemon::start_embedded(opts).await {
        Ok(daemon) => {
            if let Err(e) = daemon.serve_ipc().await {
                tracing::warn!("FileShare runs in the app without IPC: {e}");
            }
            let backend: Arc<dyn Backend> = daemon.backend.clone();
            let resolved_dl = resolve_backend_download_dir(backend.as_ref(), &download_dir).await;
            tracing::info!("running FileShare inside the app");
            // The app owns the daemon for its whole life.
            std::mem::forget(daemon);
            Ok(ConnectedBackend { backend, mode: BackendMode::Embedded, download_dir: resolved_dl })
        }
        Err(e) => {
            // Most likely a `fileshared` holds the state directory and is
            // still starting: wait for its endpoint.
            tracing::warn!("could not start FileShare in the app: {e}");
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Ok(client) = IpcBackend::connect(endpoint.clone()).await {
                    let resolved_dl = resolve_backend_download_dir(&client, &download_dir).await;
                    return Ok(ConnectedBackend {
                        backend: Arc::new(client),
                        mode: BackendMode::Daemon,
                        download_dir: resolved_dl,
                    });
                }
            }
            Err(format!("failed to start FileShare: {e}"))
        }
    }
}

/// Phones: the full daemon (rendezvous server, NAT traversal, relays,
/// discovery) in this process, configured by `<state>/config.toml`.
#[cfg(any(target_os = "ios", target_os = "android"))]
pub async fn start_embedded_backend(
    state_dir: PathBuf,
    download_dir: PathBuf,
) -> Result<ConnectedBackend, String> {
    std::fs::create_dir_all(&state_dir).map_err(|e| format!("{}: {e}", state_dir.display()))?;
    std::fs::create_dir_all(&download_dir).map_err(|e| format!("{}: {e}", download_dir.display()))?;
    let opts = fileshare_daemon::DaemonOptions {
        config_path: state_dir.join("config.toml"),
        state_dir: Some(state_dir),
        download_dir: Some(download_dir.clone()),
        socket: None,
        tcp_bind: None,
        display_name: None,
        keychain: true,
    };
    let extensions = crate::daemon_extensions();
    if extensions.iter().any(|e| e.name() == "blip") {
        enable_blip_on_first_start(&opts.config_path);
    }
    let daemon = fileshare_daemon::start_embedded_with(opts, extensions)
        .await
        .map_err(|e| format!("failed to start FileShare: {e}"))?;
    let backend: Arc<dyn Backend> = daemon.backend.clone();
    // The app owns the daemon for its whole life.
    std::mem::forget(daemon);
    Ok(ConnectedBackend { backend, mode: BackendMode::Embedded, download_dir })
}

/// A build with the Blip extension starts with Blip on, so signing in is
/// all it takes to use it.
#[cfg(any(target_os = "ios", target_os = "android"))]
/// The app has no Blip level switch: Blip is on, or the user signed out.
/// "On" must include Blip's relay (level Full), or transfers only work on
/// the same LAN and hang on cellular, where the official app still works.
fn enable_blip_on_first_start(config_path: &Path) {
    let existed = config_path.exists();
    let Ok(mut cfg) = fileshare_daemon::config::DaemonConfig::load_or_default(config_path) else {
        return;
    };
    if existed
        && (!cfg.discovery.blip
            || (cfg.discovery.blip_level == fileshare_daemon::config::BlipLevel::Full && cfg.transports.blip))
    {
        return;
    }
    cfg.discovery.blip = true;
    cfg.discovery.blip_level = fileshare_daemon::config::BlipLevel::Full;
    cfg.transports.blip = true;
    if let Err(e) = cfg.save(config_path) {
        tracing::warn!("could not write {}: {e}", config_path.display());
    }
}

async fn resolve_backend_download_dir(backend: &dyn Backend, fallback: &Path) -> PathBuf {
    match backend.config_get(Some("node.download_dir".into())).await {
        Ok(val) => val
            .get("node.download_dir")
            .and_then(|v| v.as_str())
            .map(PathBuf::from)
            .unwrap_or_else(|| fallback.to_path_buf()),
        Err(_) => fallback.to_path_buf(),
    }
}

/// How long a `fileshared` we started may take to open its endpoint. The
/// first start creates the device key and opens every listener.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
const AUTOSTART_WAIT: Duration = Duration::from_secs(20);

#[cfg(not(any(target_os = "ios", target_os = "android")))]
async fn connect_or_autostart(endpoint: &Endpoint) -> Option<IpcBackend> {
    match IpcBackend::connect(endpoint.clone()).await {
        Ok(client) => return Some(client),
        Err(e) if e.is_not_running() => {
            tracing::info!("fileshared not running at {endpoint}; attempting auto-start");
        }
        Err(e) => {
            tracing::warn!("IPC connect error ({e}); running FileShare in the app");
            return None;
        }
    }

    let mut child = spawn_fileshared_detached()?;
    let step = Duration::from_millis(200);
    let mut waited = Duration::ZERO;
    while waited < AUTOSTART_WAIT {
        tokio::time::sleep(step).await;
        waited += step;
        if let Ok(client) = IpcBackend::connect(endpoint.clone()).await {
            tracing::info!("connected to auto-started fileshared at {endpoint}");
            return Some(client);
        }
        if let Ok(Some(status)) = child.try_wait() {
            tracing::warn!(%status, "fileshared exited while starting; running FileShare in the app");
            return None;
        }
    }

    tracing::warn!("timed out waiting for auto-started fileshared; running FileShare in the app");
    None
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn find_fileshared_binary() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("FILESHARED_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }

    let bin_name = if cfg!(windows) {
        "fileshared.exe"
    } else {
        "fileshared"
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }

    // Fallback to PATH lookup via `which`-style scan so we don't accidentally
    // execute a broken command without checking.
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    // An app opened from Finder, the Dock or a desktop launcher doesn't get
    // the shell's PATH (on macOS only /usr/bin:/bin:/usr/sbin:/sbin), so
    // look where `fileshared` is usually installed.
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let dirs = [
            home.as_ref().map(|h| h.join(".local/bin")),
            home.as_ref().map(|h| h.join(".cargo/bin")),
            Some(PathBuf::from("/opt/homebrew/bin")),
            Some(PathBuf::from("/usr/local/bin")),
        ];
        for dir in dirs.into_iter().flatten() {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn spawn_fileshared_detached() -> Option<std::process::Child> {
    let Some(bin) = find_fileshared_binary() else {
        tracing::info!("fileshared binary not found next to app or on PATH");
        return None;
    };

    let mut cmd = std::process::Command::new(&bin);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    match cmd.spawn() {
        Ok(child) => {
            tracing::info!(pid = child.id(), path = %bin.display(), "spawned fileshared");
            Some(child)
        }
        Err(e) => {
            tracing::warn!(path = %bin.display(), "failed to spawn fileshared: {e}");
            None
        }
    }
}
