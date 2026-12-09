//! Out-of-tree daemon extensions.
//!
//! Integrations that live outside this repository (for example a bridge to a
//! third-party transfer service) plug into the daemon through
//! [`DaemonExtension`] and run with [`crate::cli_main`] or
//! [`crate::run_daemon_with`]. An extension can add transports, discovery
//! backends, a background task, and the account-bridge IPC surface
//! ([`BlipHandler`]), without patching this crate.

use crate::config::DaemonConfig;
use fileshare_core::{discovery::Discovery, engine::NodeBuilder, Identity, Result};
use fileshare_ipc::BlipHandler;
use std::{
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, OnceLock, RwLock},
};
use tokio::sync::watch;

pub type ExtensionTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
pub type ExtensionRunner = Box<dyn FnOnce(watch::Receiver<bool>) -> ExtensionTask + Send + 'static>;

/// The running node, filled in once it has started (after every extension
/// has registered). Extensions that send or receive through FileShare's own
/// protocol keep this and read it when they need the node.
pub type NodeSlot = Arc<OnceLock<fileshare_core::engine::Node>>;

/// What the daemon hands an extension while the node is being built.
pub struct ExtensionContext<'a> {
    /// Live configuration (IPC `config.set` updates it).
    pub config: Arc<RwLock<DaemonConfig>>,
    /// Where the configuration is persisted, if anywhere.
    pub config_path: Option<PathBuf>,
    pub identity: &'a Identity,
    pub state_dir: PathBuf,
    /// The node, once started.
    pub node: NodeSlot,
}

/// What an extension contributes.
pub struct Registered {
    pub builder: NodeBuilder,
    pub discoveries: Vec<Arc<dyn Discovery>>,
    /// Serves the `blip.*` account-bridge IPC methods.
    pub bridge: Option<Arc<dyn BlipHandler>>,
    /// Additional prefixed IPC method handlers (`"blip.accounts."`, ...).
    pub methods: Vec<(String, Arc<dyn fileshare_ipc::MethodHandler>)>,
    /// Started after the node is up; must return once the shutdown flag flips.
    pub run: Option<ExtensionRunner>,
}

impl Registered {
    pub fn unchanged(builder: NodeBuilder) -> Self {
        Self {
            builder,
            discoveries: Vec::new(),
            bridge: None,
            methods: Vec::new(),
            run: None,
        }
    }
}

pub trait DaemonExtension: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    fn register(&self, builder: NodeBuilder, ctx: &ExtensionContext<'_>) -> Result<Registered>;
}
