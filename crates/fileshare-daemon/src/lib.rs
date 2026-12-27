//! `fileshared` daemon library & runtime orchestration.

// It's never a program of its own there.
#![cfg_attr(target_os = "wasi", allow(dead_code))]

#[cfg(not(target_os = "wasi"))]
pub mod cli;
pub mod config;
pub mod groups;
pub mod identities;
pub mod identity;
pub mod metered;
pub mod module;
#[cfg_attr(target_os = "wasi", path = "module_host/none.rs")]
pub mod module_host;
pub mod modules;
pub mod notify;
pub mod people;

use crate::{
    config::{DaemonConfig, DaemonConfigHandler},
    identities::IdentityManager,
    module::{Module, Setup},
};
use fileshare_core::{
    engine::{NodeBuilder, SharedPolicy},
    store::FsStore,
};
use fileshare_ipc::{
    embedded::ConfigHandler,
    endpoint::default_endpoint_with_state,
    lock::{self, InstanceLock},
    Backend, EmbeddedBackend, Endpoint,
};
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
    /// The folder of modules that come with the app (`docs/MODULES.md`).
    pub bundled_modules: Option<PathBuf>,
}

/// Start the daemon and block until shutdown (SIGTERM, SIGINT, or IPC `shutdown`).
#[cfg(any(unix, windows))]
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
    others: Arc<IdentityManager>,
    endpoint: Endpoint,
    shut_tx: watch::Sender<bool>,
    #[cfg_attr(not(any(unix, windows)), allow(dead_code))]
    lock: InstanceLock,
}

impl EmbeddedDaemon {
    /// Stop background tasks and the node.
    pub fn shutdown(&self) {
        let _ = self.shut_tx.send(true);
        self.others.shutdown();
        self.node.shutdown();
    }

    /// Becomes `true` when the daemon is asked to stop (e.g. IPC `shutdown`).
    pub fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shut_tx.subscribe()
    }

    /// Serve IPC on the endpoint `fileshared` would use, until shutdown, so
    /// the CLI and other app windows reach this daemon like a separate one.
    #[cfg(any(unix, windows))]
    pub async fn serve_ipc(&self) -> Result<(), BoxError> {
        let server =
            fileshare_ipc::IpcServer::bind(self.endpoint.clone(), self.backend.clone()).await?;
        self.lock.listens_at(&self.endpoint);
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

/// [`start_embedded`] with more modules than the built-in ones.
pub async fn start_embedded_with(
    opts: DaemonOptions,
    extra: Vec<Arc<dyn Module>>,
) -> Result<EmbeddedDaemon, BoxError> {
    let started = start(opts, extra).await?;
    Ok(EmbeddedDaemon {
        backend: started.backend,
        node: started.node,
        others: started.others,
        endpoint: started.endpoint,
        shut_tx: started.shut_tx,
        lock: started.lock,
    })
}

struct Started {
    backend: Arc<EmbeddedBackend>,
    node: fileshare_core::engine::Node,
    others: Arc<IdentityManager>,
    endpoint: Endpoint,
    shut_tx: watch::Sender<bool>,
    shut_rx: watch::Receiver<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    lock: InstanceLock,
    cfg: Arc<RwLock<DaemonConfig>>,
}

/// [`run_daemon`] with more modules than the built-in ones.
#[cfg(any(unix, windows))]
pub async fn run_daemon_with(
    opts: DaemonOptions,
    extra: Vec<Arc<dyn Module>>,
) -> Result<(), BoxError> {
    let Started {
        backend,
        node,
        others,
        endpoint,
        shut_tx,
        shut_rx,
        #[allow(unused_mut)]
        mut tasks,
        lock,
        cfg,
    } = start(opts, extra).await?;
    let server = fileshare_ipc::IpcServer::bind(endpoint.clone(), backend.clone()).await?;
    lock.listens_at(&endpoint);
    tracing::info!(%endpoint, "IPC server listening");

    #[cfg(target_os = "linux")]
    {
        let shut_rx = shut_rx.clone();
        tasks.push(tokio::spawn(async move {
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
    let finished = futures::future::join_all(tasks);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), finished).await;
    tracing::info!("shutting down node and flushing transfer progress");
    others.shutdown();
    node.shutdown();
    Ok(())
}

async fn start(opts: DaemonOptions, extra: Vec<Arc<dyn Module>>) -> Result<Started, BoxError> {
    // Several dependencies enable both rustls backends (libp2p pulls in
    // aws-lc-rs), so rustls cannot pick a process default on its own. Choose
    // ring before any extension or backend opens a TLS connection.
    #[cfg(not(target_os = "wasi"))]
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut cfg = DaemonConfig::load_or_default(&opts.config_path)?;
    // Another folder is another device, with a key of its own.
    let keychain = opts.keychain && (opts.state_dir.is_some() || cfg.node.state_dir.is_none());
    let own_folder = opts.state_dir.is_some();
    if let Some(s) = opts.state_dir {
        cfg.node.state_dir = Some(s);
    }
    if let Some(dir) = &mut cfg.node.state_dir {
        // Others are told where it is, and may be somewhere else.
        *dir = std::path::absolute(&*dir)?;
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

    let lock = InstanceLock::acquire(&state_dir).map_err(|e| match lock::is_taken(&e) {
        true => format!("FileShare is already running in {}", state_dir.display()),
        false => format!("{}: {e}", state_dir.display()),
    })?;

    let (id_catalog, primary_slug, identity) =
        identities::load_default_identity_for_daemon(&state_dir, keychain)?;
    let mut node_cfg = cfg.to_node_config();
    node_cfg.state_dir = identities::transfers_of(&state_dir, &primary_slug);
    let own_dir = node_cfg.state_dir.clone();
    let store = FsStore::open(&own_dir)?.peers_in(&state_dir);
    if let Err(e) = identities::take_contacts(&state_dir, &primary_slug, &store) {
        tracing::warn!("some contacts may be missing: {e}");
    }
    let cfg_shared = Arc::new(RwLock::new(cfg));
    let endpoint = {
        let cfg_guard = cfg_shared.read().unwrap();
        if let Some(ref sock) = opts.socket {
            Endpoint::from_user_arg(sock)
        } else if let Some(sock_path) = cfg_guard.ipc.socket_path.as_ref().filter(|_| !own_folder) {
            // It's for the FileShare that has these settings.
            Endpoint::unix(sock_path.clone())
        } else {
            default_endpoint_with_state(&state_dir)
        }
    };

    modules::warn_of_missing(&cfg_shared.read().unwrap());
    let (shut_tx, shut_rx) = watch::channel(false);
    let mut setup = Setup::new(
        cfg_shared.clone(),
        Some(opts.config_path.clone()),
        identity.clone(),
        own_dir,
        shut_rx.clone(),
    );
    setup.add(modules::connections()).await?;
    setup.add(modules::services()).await?;
    setup.add(extra).await?;
    let people = people::People::open(&state_dir, cfg_shared.clone(), setup.backend.clone());
    let people = Arc::new(people);
    setup.methods("people.", people.clone());
    let who = people.clone();
    setup.run(move |node, shut| who.run(node, shut));
    let groups = groups::Groups::open(&state_dir, setup.backend.clone(), people.clone());
    let groups = Arc::new(groups);
    setup.methods("groups.", groups.clone());
    let their = groups.clone();
    setup.run(move |node, shut| their.run(node, shut));
    module_host::host(&mut setup, opts.bundled_modules.clone(), people.clone());
    // For all identities, and there before anyone can offer something.
    let policy = SharedPolicy::new(node_cfg.limits, node_cfg.pause_on_metered);
    policy.set_trust(people.clone());
    policy.set_groups(groups.together());
    let builder = NodeBuilder::new(identity, node_cfg).store(Arc::new(store));
    let (node, tasks) = setup.start(builder.policy(Arc::new(policy))).await?;
    tracing::info!(
        peer_id = %node.peer_id(),
        fingerprint = %node.peer_id().fingerprint(),
        listen = ?node.listen_addresses(),
        discovery = ?node.discovery_names(),
        "fileshared node started"
    );

    let shut_tx_ipc = shut_tx.clone();
    config::spawn_metered_watch(cfg_shared.clone(), node.clone(), shut_rx.clone());
    let id_mgr = identities::IdentityManager::new(
        id_catalog,
        primary_slug,
        node.clone(),
        cfg_shared.clone(),
        groups,
        shut_rx.clone(),
    );
    let _ = setup.others.set(Arc::downgrade(&id_mgr));
    // Whoever asks for the transfers is to hear of theirs as well.
    id_mgr.start_others().await;
    let cfg_handler = Arc::new(
        DaemonConfigHandler::new(cfg_shared.clone(), Some(opts.config_path.clone()))
            .with_node(node.clone())
            .with_others(id_mgr.clone()),
    );
    if people.lost {
        ConfigHandler::set(&*cfg_handler, "node.accept_from_contacts", false.into())?;
    }

    let mut embedded = EmbeddedBackend::new(node.clone())
        .with_discovery(setup.discovery_set())
        .with_config_handler(cfg_handler)
        .with_identity_backend(id_mgr.clone())
        .with_method_handler("identities.", id_mgr.clone())
        .with_version(env!("CARGO_PKG_VERSION"))
        .with_folder(state_dir.clone())
        .with_who(people.clone())
        .with_shutdown_hook(move || {
            let _ = shut_tx_ipc.send(true);
        });

    for bridge in setup.bridges {
        embedded = embedded.with_transfer_bridge(bridge);
    }
    for (prefix, handler) in setup.methods {
        embedded = embedded.with_method_handler(prefix, handler);
    }

    let backend = Arc::new(embedded);
    let up: Arc<dyn Backend> = backend.clone();
    let _ = setup.backend.set(Arc::downgrade(&up));
    // What's told from now on has the names the user knows.
    tokio::spawn(async move { people.everyone(true).await.map(drop) });
    Ok(Started {
        backend,
        node,
        others: id_mgr,
        endpoint,
        shut_tx,
        shut_rx,
        tasks,
        lock,
        cfg: cfg_shared,
    })
}

#[cfg(any(unix, windows))]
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
    // Closing its window, logging off, and shutting down, too.
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
        let (Ok(mut close), Ok(mut logoff), Ok(mut shutdown)) =
            (ctrl_close(), ctrl_logoff(), ctrl_shutdown())
        else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = close.recv() => {}
            _ = logoff.recv() => {}
            _ = shutdown.recv() => {}
        }
    }
}
