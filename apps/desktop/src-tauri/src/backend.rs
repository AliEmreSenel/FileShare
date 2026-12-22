//! Backend selection.
//!
//! On desktop, connects to `fileshared` via `IpcBackend` (auto-starting the daemon
//! if it isn't running yet) and otherwise runs the same daemon in the app.
//! On iOS and Android, always runs the daemon inside the app sandbox.
#![cfg_attr(any(target_os = "ios", target_os = "android"), allow(unused))]

use fileshare_ipc::{
    endpoint::default_endpoint_with_state, Backend, Endpoint, IpcBackend, IpcClientConfig,
};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackendMode {
    Daemon,
    Embedded,
}

/// The app's connection to `fileshared` survives a daemon restart: it
/// reconnects and re-subscribes on its own (see [`crate::watch_daemon`]).
fn app_ipc_config() -> IpcClientConfig {
    IpcClientConfig {
        reconnect: true,
        ..Default::default()
    }
}

/// Connect to `fileshared` the way the app stays connected to it.
async fn connect_daemon(endpoint: &Endpoint) -> fileshare_ipc::Result<IpcBackend> {
    IpcBackend::connect_with_config(endpoint.clone(), app_ipc_config()).await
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
async fn start_in_app(
    endpoint: &Endpoint,
    download_dir: PathBuf,
) -> Result<ConnectedBackend, String> {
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
            Ok(ConnectedBackend {
                backend,
                mode: BackendMode::Embedded,
                download_dir: resolved_dl,
            })
        }
        Err(e) => {
            // Most likely a `fileshared` holds the state directory and is
            // still starting: wait for its endpoint.
            tracing::warn!("could not start FileShare in the app: {e}");
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Ok(client) = connect_daemon(endpoint).await {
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
    std::fs::create_dir_all(&download_dir)
        .map_err(|e| format!("{}: {e}", download_dir.display()))?;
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
    Ok(ConnectedBackend {
        backend,
        mode: BackendMode::Embedded,
        download_dir,
    })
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
            || (cfg.discovery.blip_level == fileshare_daemon::config::BlipLevel::Full
                && cfg.transports.blip))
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
    match connect_daemon(endpoint).await {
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
        if let Ok(client) = connect_daemon(endpoint).await {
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

/// Start `fileshared` again after it stopped while the app was connected.
/// `false` when there is no `fileshared` to start.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub fn restart_daemon() -> bool {
    spawn_fileshared_detached().is_some()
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
