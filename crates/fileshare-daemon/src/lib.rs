//! `fileshared` daemon library & runtime orchestration.

#[cfg(feature = "bluetooth")]
pub mod bluetooth;
pub mod cli;
pub mod config;
pub mod extension;
pub mod identities;
pub mod identity;
pub mod lock;
pub mod mailbox;
pub mod metered;
pub mod notify;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod plugin_host;
pub mod plugins;
#[cfg(feature = "rendezvous")]
pub mod relay;
#[cfg(feature = "rendezvous")]
pub mod relay_serve;

use crate::{
    config::{DaemonConfig, DaemonConfigHandler},
    lock::InstanceLock,
    plugins::register_plugins_with_config,
};
use fileshare_core::engine::NodeBuilder;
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
    /// Also keep the device key in the system keychain (see [`identity`]).
    pub keychain: bool,
}

/// Start the daemon and block until shutdown (SIGTERM, SIGINT, or IPC `shutdown`).
pub async fn run_daemon(
    opts: DaemonOptions,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    run_daemon_with(opts, Vec::new()).await
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A daemon running inside another process (the apps), with every
/// configured transport and discovery backend. It serves no IPC unless
/// asked to ([`Self::serve_ipc`]).
pub struct EmbeddedDaemon {
    pub backend: Arc<EmbeddedBackend>,
    pub node: fileshare_core::engine::Node,
    endpoint: Endpoint,
    shut_tx: watch::Sender<bool>,
    _lock: InstanceLock,
}

impl EmbeddedDaemon {
    /// Stop background tasks and the node.
    pub fn shutdown(&self) {
        let _ = self.shut_tx.send(true);
        self.node.shutdown();
    }

    /// Becomes `true` when the daemon is asked to stop (e.g. IPC `shutdown`).
    pub fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shut_tx.subscribe()
    }

    /// Serve IPC on the endpoint `fileshared` would use, until shutdown, so
    /// the CLI and other app windows reach this daemon like a separate one.
    pub async fn serve_ipc(&self) -> Result<(), BoxError> {
        let server = IpcServer::bind(self.endpoint.clone(), self.backend.clone()).await?;
        tracing::info!(endpoint = %self.endpoint, "IPC server listening in the app");
        let shut_rx = self.shut_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = server.serve(shut_rx).await {
                tracing::warn!("in-app IPC server stopped: {e}");
            }
        });
        Ok(())
    }
}

/// Start the daemon in this process without an IPC endpoint.
pub async fn start_embedded(opts: DaemonOptions) -> Result<EmbeddedDaemon, BoxError> {
    start_embedded_with(opts, Vec::new()).await
}

/// [`start_embedded`] with daemon extensions (as [`run_daemon_with`]).
pub async fn start_embedded_with(
    opts: DaemonOptions,
    extensions: Vec<Arc<dyn extension::DaemonExtension>>,
) -> Result<EmbeddedDaemon, BoxError> {
    let started = start(opts, extensions).await?;
    Ok(EmbeddedDaemon {
        backend: started.backend,
        node: started.node,
        endpoint: started.endpoint,
        shut_tx: started.shut_tx,
        _lock: started.lock,
    })
}

struct Started {
    backend: Arc<EmbeddedBackend>,
    node: fileshare_core::engine::Node,
    endpoint: Endpoint,
    shut_tx: watch::Sender<bool>,
    shut_rx: watch::Receiver<bool>,
    ext_tasks: Vec<tokio::task::JoinHandle<()>>,
    lock: InstanceLock,
    cfg: Arc<RwLock<DaemonConfig>>,
}

/// Like [`run_daemon`], with out-of-tree [`extension::DaemonExtension`]s.
pub async fn run_daemon_with(
    opts: DaemonOptions,
    extensions: Vec<Arc<dyn extension::DaemonExtension>>,
) -> Result<(), BoxError> {
    let Started {
        backend,
        node,
        endpoint,
        shut_tx,
        shut_rx,
        #[allow(unused_mut)]
        mut ext_tasks,
        lock: _lock,
        cfg,
    } = start(opts, extensions).await?;
    let server = IpcServer::bind(endpoint.clone(), backend.clone()).await?;
    tracing::info!(%endpoint, "IPC server listening");

    #[cfg(target_os = "linux")]
    {
        let shut_rx = shut_rx.clone();
        ext_tasks.push(tokio::spawn(async move {
            let shown = match zbus::Connection::session().await {
                Ok(bus) => {
                    let show = move || {
                        let node = &cfg.read().unwrap().node;
                        notify::Show {
                            offers: node.notify_offers,
                            transfers: node.notify_transfers,
                        }
                    };
                    notify::run(bus, backend, show, shut_rx).await
                }
                Err(e) => Err(e.into()),
            };
            if let Err(e) = shown {
                tracing::info!("no desktop notifications: {e}");
            }
        }));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cfg;

    // Spawn signal listener for SIGINT and SIGTERM.
    let shut_tx_sig = shut_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!("received shutdown signal");
        let _ = shut_tx_sig.send(true);
    });

    server.serve(shut_rx).await?;
    for t in ext_tasks {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), t).await;
    }
    tracing::info!("shutting down node and flushing transfer progress");
    node.shutdown();
    Ok(())
}

async fn start(
    opts: DaemonOptions,
    extensions: Vec<Arc<dyn extension::DaemonExtension>>,
) -> Result<Started, BoxError> {
    // Several dependencies enable both rustls backends (libp2p pulls in
    // aws-lc-rs), so rustls cannot pick a process default on its own. Choose
    // ring before any extension or backend opens a TLS connection.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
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

    let lock = InstanceLock::acquire(&state_dir).map_err(|e| {
        format!(
            "another fileshared instance is already running in {} ({e})",
            state_dir.display()
        )
    })?;

    let (id_catalog, primary_slug, identity) =
        identities::load_default_identity_for_daemon(&state_dir, opts.keychain)?;
    let node_cfg = cfg.to_node_config();
    let cfg_shared = Arc::new(RwLock::new(cfg));
    let builder = NodeBuilder::new(identity.clone(), node_cfg);
    let (mut builder, mut bundle) = register_plugins_with_config(
        builder,
        cfg_shared.clone(),
        Some(opts.config_path.clone()),
        &identity,
    )?;
    let mut bridge = None;
    let mut extra_methods = Vec::new();
    let mut runners = Vec::new();
    let node_slot = extension::NodeSlot::default();
    for ext in &extensions {
        let ctx = extension::ExtensionContext {
            config: cfg_shared.clone(),
            config_path: Some(opts.config_path.clone()),
            identity: &identity,
            state_dir: state_dir.clone(),
            node: node_slot.clone(),
        };
        let reg = ext.register(builder, &ctx)?;
        builder = reg.builder;
        for d in reg.discoveries {
            builder = builder.discovery(d.clone());
            bundle.discovery.add(d);
        }
        if let Some(b) = reg.bridge {
            if bridge.is_some() {
                tracing::warn!(extension = ext.name(), "ignoring second account bridge");
            } else {
                bridge = Some(b);
            }
        }
        extra_methods.extend(reg.methods);
        runners.extend(reg.run);
        tracing::info!(extension = ext.name(), "registered daemon extension");
    }

    #[cfg(feature = "bluetooth")]
    let ble = bluetooth::discovery(&identity);
    #[cfg(feature = "bluetooth")]
    if let Some(b) = &ble {
        builder = builder
            .discovery(b.clone())
            .transport(Arc::new(b.transport()));
        bundle.discovery.add(b.clone());
    }

    let node = builder.start().await?;
    let _ = node_slot.set(node.clone());
    tracing::info!(
        peer_id = %node.peer_id(),
        fingerprint = %node.peer_id().fingerprint(),
        listen = ?node.listen_addresses(),
        discovery = ?node.discovery_names(),
        "fileshared node started"
    );

    let endpoint = {
        let cfg_guard = cfg_shared.read().unwrap();
        if let Some(ref sock) = opts.socket {
            Endpoint::from_user_arg(sock)
        } else if let Some(ref sock_path) = cfg_guard.ipc.socket_path {
            Endpoint::unix(sock_path.clone())
        } else {
            default_endpoint_with_state(&state_dir)
        }
    };

    let (shut_tx, shut_rx) = watch::channel(false);
    mailbox::spawn(
        node.clone(),
        bundle.rendezvous.clone(),
        cfg_shared.clone(),
        state_dir.clone(),
        shut_rx.clone(),
    );
    let shut_tx_ipc = shut_tx.clone();
    #[cfg(feature = "bluetooth")]
    let (bt_transfers, bt_methods) =
        bluetooth::start(cfg_shared.clone(), ble, shut_rx.clone()).await;

    #[cfg(feature = "rendezvous")]
    let relay_methods = {
        let status = relay_serve::start(
            cfg_shared.clone(),
            identity.clone(),
            bundle.relay_pool.clone(),
            bundle.lan.clone(),
            shut_rx.clone(),
        )
        .await;
        if let Some(pool) = bundle.relay_pool.clone() {
            relay_serve::spawn_finder(
                cfg_shared.clone(),
                identity.clone(),
                pool,
                node.clone(),
                bundle.lan.clone(),
                status.clone(),
                shut_rx.clone(),
            );
        }
        Arc::new(relay::RelayMethods::new(
            cfg_shared.clone(),
            Some(opts.config_path.clone()),
            identity.clone(),
            bundle.relay_pool.clone(),
            Some(status),
            Some(node.clone()),
            bundle.lan.clone(),
        ))
    };
    let cfg_handler = Arc::new(
        DaemonConfigHandler::new(cfg_shared.clone(), Some(opts.config_path.clone()))
            .with_node(node.clone()),
    );
    config::spawn_metered_watch(cfg_shared.clone(), node.clone(), shut_rx.clone());
    let id_mgr = identities::IdentityManager::new(
        id_catalog,
        primary_slug,
        node.clone(),
        cfg_shared.clone(),
        shut_rx.clone(),
    );
    let id_resume = id_mgr.clone();
    tokio::spawn(async move {
        id_resume.resume_secondary_transfers().await;
    });

    #[allow(unused_mut)]
    let mut embedded = EmbeddedBackend::new(node.clone())
        .with_discovery(bundle.discovery)
        .with_config_handler(cfg_handler)
        .with_identity_backend(id_mgr.clone())
        .with_method_handler("identities.", id_mgr)
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_shutdown_hook(move || {
            let _ = shut_tx_ipc.send(true);
        });

    #[cfg(feature = "rendezvous")]
    {
        embedded = embedded.with_method_handler("relay.", relay_methods);
    }
    if let Some(b) = bridge {
        embedded = embedded.with_blip_handler(b);
    }
    #[cfg(feature = "bluetooth")]
    {
        if let Some(t) = bt_transfers {
            embedded = embedded.with_transfer_bridge(t);
        }
        embedded = embedded.with_method_handler("bluetooth.", bt_methods);
    }
    for (prefix, handler) in extra_methods {
        embedded = embedded.with_method_handler(prefix, handler);
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        let dir = state_dir.join("plugins");
        let plugins = plugin_host::Plugins::start(dir, cfg_shared.clone(), shut_rx.clone());
        embedded = embedded
            .with_transfer_bridge(plugins.clone())
            .with_method_handler("plugin.", plugins);
    }
    let ext_tasks: Vec<_> = runners
        .into_iter()
        .map(|run| tokio::spawn(run(shut_rx.clone())))
        .collect();

    let backend = Arc::new(embedded);
    Ok(Started {
        backend,
        node,
        endpoint,
        shut_tx,
        shut_rx,
        ext_tasks,
        lock,
        cfg: cfg_shared,
    })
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
