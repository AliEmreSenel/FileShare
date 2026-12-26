//! Backend connection helper: uses `IpcBackend` when daemon is running,
//! or falls back to an in-process one-shot `EmbeddedBackend`.

use fileshare_core::{
    engine::{default_dirs, NodeBuilder},
    transport::{tcp::TcpTransport, Transport},
    Identity,
};
use fileshare_ipc::{
    lock::{self, endpoint_of, InstanceLock},
    Backend, EmbeddedBackend, Endpoint, IpcBackend, IpcClientConfig, IpcError,
};
use std::{path::PathBuf, sync::Arc};

pub struct BackendSession {
    pub backend: Arc<dyn Backend>,
    pub embedded: bool,
    pub endpoint: Endpoint,
    /// Of the folder, if it's embedded.
    _lock: Option<InstanceLock>,
}

impl BackendSession {
    pub async fn finish(self) {
        if self.embedded {
            let _ = self.backend.shutdown().await;
        }
    }
}

pub async fn connect_or_embedded(
    socket: Option<&str>,
    state_dir: Option<PathBuf>,
    download_dir: Option<PathBuf>,
    force_one_shot: bool,
) -> Result<BackendSession, IpcError> {
    let state = state_dir.unwrap_or_else(|| lock::state_dir(None));
    let download = download_dir.unwrap_or_else(|| default_dirs("fileshare").1);
    let endpoint = match socket {
        Some(s) => Endpoint::from_user_arg(s),
        None => endpoint_of(&state),
    };

    if !force_one_shot {
        // What takes a while goes on after the service was restarted.
        let config = IpcClientConfig {
            reconnect: true,
            ..Default::default()
        };
        match IpcBackend::connect_with_config(endpoint.clone(), config).await {
            Ok(client) => {
                return Ok(BackendSession {
                    backend: Arc::new(client),
                    embedded: false,
                    endpoint,
                    _lock: None,
                });
            }
            // Told where it runs: never act as someone else instead.
            Err(e) if e.is_not_running() && socket.is_some() => {
                return Err(IpcError::Protocol(format!(
                    "FileShare isn't running at {endpoint}."
                )));
            }
            Err(e) if e.is_not_running() => {}
            Err(e) => return Err(e),
        }
    }

    let lock = InstanceLock::acquire(&state).map_err(|e| {
        IpcError::Protocol(match force_one_shot {
            _ if !lock::is_taken(&e) => format!("{}: {e}", state.display()),
            true => format!(
                "FileShare is running with {}: use it without --one-shot, or another --state-dir.",
                state.display()
            ),
            false => format!(
                "FileShare is running with {}, but it doesn't answer at {endpoint}.",
                state.display()
            ),
        })
    })?;
    let identity = Identity::load_or_create(&state.join("identity.key"))?;
    let mut cfg = fileshare_core::engine::NodeConfig::new(state, download);
    cfg.display_name = fileshare_ipc::hostname();

    let tcp: Arc<dyn Transport> = Arc::new(TcpTransport {
        bind: "0.0.0.0:0".parse().expect("valid bind addr"),
        port_in: None,
    });
    let node = NodeBuilder::new(identity, cfg)
        .transport(tcp)
        .start()
        .await?;

    let backend = Arc::new(EmbeddedBackend::new(node).with_version(env!("CARGO_PKG_VERSION")));
    Ok(BackendSession {
        backend,
        embedded: true,
        endpoint,
        _lock: Some(lock),
    })
}
