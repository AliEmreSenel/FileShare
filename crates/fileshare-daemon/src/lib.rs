//! `fileshared` daemon library & runtime orchestration.

pub mod config;
pub mod lock;
pub mod mailbox;
pub mod plugins;

use crate::{
    config::{DaemonConfig, DaemonConfigHandler},
    lock::InstanceLock,
    plugins::register_plugins,
};
use fileshare_core::{engine::NodeBuilder, Identity};
use fileshare_ipc::{endpoint::default_endpoint_with_state, EmbeddedBackend, Endpoint, IpcServer};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock},
};
use tokio::sync::watch;

#[derive(Clone, Debug)]
pub struct DaemonOptions {
    pub config_path: PathBuf,
    pub state_dir: Option<PathBuf>,
    pub download_dir: Option<PathBuf>,
    pub socket: Option<String>,
    pub tcp_bind: Option<String>,
    pub display_name: Option<String>,
}

/// Start the daemon and block until shutdown (SIGTERM, SIGINT, or IPC `shutdown`).
pub async fn run_daemon(opts: DaemonOptions) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut cfg = DaemonConfig::load_or_default(&opts.config_path)?;
    if let Some(s) = opts.state_dir {
        cfg.node.state_dir = Some(s);
    }
    if let Some(d) = opts.download_dir {
        cfg.node.download_dir = Some(d);
    }
    if let Some(bind) = opts.tcp_bind {
        cfg.transports.tcp_bind = bind;
    }
    if let Some(name) = opts.display_name {
        cfg.node.display_name = Some(name);
    }

    let (state_dir, _download_dir) = cfg.resolve_dirs();
    std::fs::create_dir_all(&state_dir)?;

    let _lock = InstanceLock::acquire(&state_dir).map_err(|e| {
        format!(
            "another fileshared instance is already running in {} ({e})",
            state_dir.display()
        )
    })?;

    let identity = Identity::load_or_create(&state_dir.join("identity.key"))?;
    let node_cfg = cfg.to_node_config();
    let builder = NodeBuilder::new(identity.clone(), node_cfg);
    let (builder, bundle) = register_plugins(builder, &cfg, &identity)?;

    let node = builder.start().await?;
    tracing::info!(
        peer_id = %node.peer_id(),
        fingerprint = %node.peer_id().fingerprint(),
        listen = ?node.listen_addresses(),
        discovery = ?node.discovery_names(),
        "fileshared node started"
    );

    let endpoint = if let Some(ref sock) = opts.socket {
        Endpoint::from_user_arg(sock)
    } else if let Some(ref sock_path) = cfg.ipc.socket_path {
        Endpoint::unix(sock_path.clone())
    } else {
        default_endpoint_with_state(&state_dir)
    };

    let (shut_tx, shut_rx) = watch::channel(false);
    mailbox::spawn(node.clone(), bundle.rendezvous.clone(), cfg.mailbox.clone(), state_dir.clone(), shut_rx.clone());
    let shut_tx_ipc = shut_tx.clone();

    let cfg_shared = Arc::new(RwLock::new(cfg));
    let cfg_handler = Arc::new(DaemonConfigHandler::new(
        cfg_shared,
        Some(opts.config_path.clone()),
    ));

    let backend = Arc::new(
        EmbeddedBackend::new(node.clone())
            .with_discovery(bundle.discovery)
            .with_config_handler(cfg_handler)
            .with_version(env!("CARGO_PKG_VERSION"))
            .with_shutdown_hook(move || {
                let _ = shut_tx_ipc.send(true);
            }),
    );

    let server = IpcServer::bind(endpoint.clone(), backend).await?;
    tracing::info!(%endpoint, "IPC server listening");

    // Spawn signal listener for SIGINT and SIGTERM.
    let shut_tx_sig = shut_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!("received shutdown signal");
        let _ = shut_tx_sig.send(true);
    });

    server.serve(shut_rx).await?;
    tracing::info!("shutting down node and flushing transfer progress");
    node.shutdown();
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
