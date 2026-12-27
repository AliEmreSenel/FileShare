//! Backend selection.
//!
//! On desktop, connects to `fileshared` via `IpcBackend` (auto-starting the daemon
//! if it isn't running yet) and otherwise runs the same daemon in the app.
//! On iOS and Android, always runs the daemon inside the app sandbox.
#![cfg_attr(any(target_os = "ios", target_os = "android"), allow(unused))]

use fileshare_app::BackendMode;
use fileshare_core::engine::Status;
use fileshare_daemon::EmbeddedDaemon;
use fileshare_ipc::{
    lock::{self, endpoint_of, state_dir, InstanceLock},
    module::older,
    Backend, IpcBackend, IpcClientConfig,
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

/// The app's connection to `fileshared` survives a daemon restart: it
/// reconnects and re-subscribes on its own (see [`crate::watch_daemon`]).
fn app_ipc_config() -> IpcClientConfig {
    IpcClientConfig {
        reconnect: true,
        ..Default::default()
    }
}

/// Connect to `fileshared` the way the app stays connected to it.
/// Where it is can change with each start.
async fn connect_daemon() -> fileshare_ipc::Result<IpcBackend> {
    // Without readable settings none runs.
    let at = endpoint_of(&state_dir(None)?);
    IpcBackend::connect_with_config(at, app_ipc_config()).await
}

pub struct ConnectedBackend {
    pub backend: Arc<dyn Backend>,
    pub mode: BackendMode,
    pub download_dir: PathBuf,
    /// If it runs in here: it's to save everything before the app ends.
    pub daemon: Option<EmbeddedDaemon>,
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
        let _ = state_dir;
        if let Some(client) = connect_or_autostart().await {
            let resolved_dl = resolve_backend_download_dir(&client, &download_dir).await;
            return Ok(ConnectedBackend {
                backend: Arc::new(client),
                mode: BackendMode::Daemon,
                download_dir: resolved_dl,
                daemon: None,
            });
        }
        start_in_app(download_dir).await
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
async fn start_in_app(download_dir: PathBuf) -> Result<ConnectedBackend, String> {
    let opts = fileshare_daemon::DaemonOptions {
        config_path: fileshare_daemon::config::default_config_path(),
        state_dir: None,
        download_dir: None,
        socket: None,
        tcp_bind: None,
        display_name: None,
        keychain: true,
        bundled_modules: None,
    };
    match fileshare_daemon::start_embedded(opts).await {
        Ok(daemon) => {
            if let Err(e) = daemon.serve_ipc().await {
                tracing::warn!("FileShare runs in the app without IPC: {e}");
            }
            let backend: Arc<dyn Backend> = daemon.backend.clone();
            let resolved_dl = resolve_backend_download_dir(backend.as_ref(), &download_dir).await;
            tracing::info!("running FileShare inside the app");
            Ok(ConnectedBackend {
                backend,
                mode: BackendMode::Embedded,
                download_dir: resolved_dl,
                daemon: Some(daemon),
            })
        }
        Err(e) => {
            // If a `fileshared` holds the state directory it's still starting:
            // wait for its endpoint.
            tracing::warn!("could not start FileShare in the app: {e}");
            let folder = state_dir(None).unwrap_or_default();
            let taken = InstanceLock::acquire(&folder).is_err_and(|e| lock::is_taken(&e));
            for _ in 0..if taken { 50 } else { 0 } {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if let Ok(client) = connect_daemon().await {
                    let resolved_dl = resolve_backend_download_dir(&client, &download_dir).await;
                    return Ok(ConnectedBackend {
                        backend: Arc::new(client),
                        mode: BackendMode::Daemon,
                        download_dir: resolved_dl,
                        daemon: None,
                    });
                }
            }
            Err(e.to_string())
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
        // Next to the program, in an iPhone app.
        bundled_modules: std::env::current_exe()
            .ok()
            .filter(|_| cfg!(target_os = "ios"))
            .map(|p| p.with_file_name("modules")),
    };
    let daemon = fileshare_daemon::start_embedded_with(opts, crate::modules())
        .await
        .map_err(|e| format!("failed to start FileShare: {e}"))?;
    let backend: Arc<dyn Backend> = daemon.backend.clone();
    Ok(ConnectedBackend {
        backend,
        mode: BackendMode::Embedded,
        download_dir,
        daemon: Some(daemon),
    })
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
pub const AUTOSTART_WAIT: Duration = Duration::from_secs(60);

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(not(any(target_os = "ios", target_os = "android")))]
async fn connect_or_autostart() -> Option<IpcBackend> {
    let mut started = match connect_daemon().await {
        Ok(client) => {
            let new = find_fileshared_binary();
            let gone = match new {
                Some(new) if makes_way(&client, &new).await => end(&client).await,
                _ => None,
            };
            match gone {
                Some(unit) => start_fileshared(unit)?,
                None => return Some(client),
            }
        }
        Err(e) if e.is_not_running() => {
            tracing::info!("fileshared isn't running; attempting auto-start");
            start_fileshared(false)?
        }
        Err(e) => {
            tracing::warn!("IPC connect error ({e}); running FileShare in the app");
            return None;
        }
    };

    let step = Duration::from_millis(200);
    let mut waited = Duration::ZERO;
    while waited < AUTOSTART_WAIT {
        tokio::time::sleep(step).await;
        waited += step;
        if let Ok(client) = connect_daemon().await {
            tracing::info!("connected to auto-started fileshared");
            return Some(client);
        }
        if started.ended() {
            tracing::warn!("fileshared exited while starting; running FileShare in the app");
            return None;
        }
    }

    tracing::warn!("timed out waiting for auto-started fileshared; running FileShare in the app");
    None
}

/// FileShare may have been updated while its service ran on: that ends if the
/// `new` one is newer. Not while files are on their way: then the next time the
/// app starts. What's with someone who's away may wait for days.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
async fn makes_way(runs: &dyn Backend, new: &Path) -> bool {
    let Ok(status) = runs.status().await else {
        return false;
    };
    let mut says = tokio::process::Command::new(new);
    #[cfg(windows)]
    says.creation_flags(CREATE_NO_WINDOW);
    let says = says.arg("--version").output();
    let says = tokio::time::timeout(Duration::from_secs(5), says).await;
    let Ok(Ok(says)) = says else { return false };
    let says = String::from_utf8_lossy(&says.stdout);
    if !older(&status.version, &says) {
        return false;
    }
    let far = async || {
        let all = runs.transfers_list().await.ok()?;
        let going = all.into_iter().filter(|t| t.status == Status::Active);
        Some(HashMap::<_, _>::from_iter(
            going.map(|t| (t.id, t.bytes_done)),
        ))
    };
    let Some(before) = far().await else {
        return false;
    };
    if !before.is_empty() {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if far().await != Some(before) {
            return false;
        }
    }
    tracing::info!(
        "fileshared {} makes way for {}",
        status.version,
        says.trim()
    );
    true
}

/// End the one that runs, for another to take its place. Whether that was the
/// user's service of systemd; nothing if it's still there.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub async fn end(runs: &dyn Backend) -> Option<bool> {
    let service = systemctl("is-active");
    let ended = lock::stop(runs, &state_dir(None).unwrap_or_default()).await;
    if let Err(e) = ended {
        tracing::warn!("fileshared doesn't end: {e}");
        return None;
    }
    // Another one, with a folder of its own, goes on.
    for _ in 0..20 {
        if !service || !systemctl("is-active") {
            return Some(service);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Some(false)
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
pub fn restart_daemon(unit: bool) -> bool {
    start_fileshared(unit).is_some()
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
enum Started {
    Own(std::process::Child),
    /// The user's service of systemd, which goes on looking after it.
    Unit,
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
impl Started {
    fn ended(&mut self) -> bool {
        match self {
            Self::Own(child) => matches!(child.try_wait(), Ok(Some(_))),
            Self::Unit => !systemctl("is-active"),
        }
    }
}

/// Whether it says yes about `fileshared`.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn systemctl(what: &str) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let mut ask = std::process::Command::new("systemctl");
    ask.args(["--user", "--quiet", what, "fileshared.service"]);
    ask.stdin(Stdio::null()).stdout(Stdio::null());
    let says = ask.stderr(Stdio::null()).status();
    says.is_ok_and(|s| s.success())
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn start_fileshared(unit: bool) -> Option<Started> {
    if unit && systemctl("start") {
        return Some(Started::Unit);
    }
    spawn_fileshared_detached().map(Started::Own)
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
fn spawn_fileshared_detached() -> Option<std::process::Child> {
    let Some(bin) = find_fileshared_binary() else {
        tracing::info!("fileshared binary not found next to app or on PATH");
        return None;
    };

    let mut cmd = std::process::Command::new(&bin);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use fileshare_core::{
        engine::{NodeBuilder, NodeConfig},
        Identity,
    };
    use fileshare_ipc::EmbeddedBackend;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn a_service_from_before_an_update_makes_way() {
        let dir = tempfile::tempdir().unwrap();
        let new = |says: &str| {
            let at = dir.path().join(says);
            std::fs::write(&at, format!("#!/bin/sh\necho fileshared {says}")).unwrap();
            std::fs::set_permissions(&at, PermissionsExt::from_mode(0o755)).unwrap();
            at
        };
        let config = NodeConfig::new(dir.path().join("state"), dir.path().join("in"));
        let node = NodeBuilder::new(Identity::generate(), config).start();
        let node = node.await.unwrap();
        // It ends a moment after it was told to.
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        let runs = EmbeddedBackend::new(node)
            .with_version("0.2.0")
            .with_folder(dir.path().to_path_buf())
            .with_shutdown_hook(move || {
                let _ = tell.send(());
            });
        let its = InstanceLock::acquire(dir.path()).unwrap();
        let ends = tokio::spawn(async move {
            told.recv().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(its);
        });
        for not_newer in [new("0.1.9"), new("0.2.0"), dir.path().join("none")] {
            assert!(!makes_way(&runs, &not_newer).await);
        }
        assert!(makes_way(&runs, &new("0.3.0")).await);
        assert!(!ends.is_finished());
        assert_eq!(end(&runs).await, Some(false));
        assert!(InstanceLock::acquire(dir.path()).is_ok());
    }
}
