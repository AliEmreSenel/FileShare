//! What the daemon is made of. Each way to reach other devices, to find
//! them and to move files to other apps is a [`Module`] that adds itself to
//! the daemon while it starts. The built-in ones are in [`crate::modules`];
//! a program with more of its own hands them to [`crate::run_daemon_with`]
//! or [`crate::start_embedded_with`].

use crate::config::DaemonConfig;
use async_trait::async_trait;
use fileshare_core::{
    discovery::{Discovery, DiscoverySet},
    engine::{Node, NodeBuilder},
    transport::{Address, Transport},
    Identity, Result,
};
use fileshare_ipc::{plugin::Plugin, Backend, MethodHandler, TransferBridge};
use std::{
    any::{Any, TypeId},
    collections::HashMap,
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{Arc, OnceLock, RwLock, Weak},
};
use tokio::{sync::watch, task::JoinHandle};

/// The running node, filled in once every module has registered.
pub type NodeSlot = Arc<OnceLock<Node>>;
/// What FileShare's clients talk to, filled in once the daemon is up.
pub type BackendSlot = Arc<OnceLock<Weak<dyn Backend>>>;

type Task = Pin<Box<dyn Future<Output = ()> + Send>>;
type Runner = Box<dyn FnOnce(Node, watch::Receiver<bool>) -> Task + Send>;

#[async_trait]
pub trait Module: Send + Sync {
    /// Add to `setup` what this module does, as far as the configuration
    /// wants it. An error keeps the daemon from starting.
    async fn register(&self, setup: &mut Setup) -> Result<()>;
}

/// A way to send files to, and take them from, something other than
/// FileShare, run in this process like an installed plugin is in its own.
#[derive(Clone)]
pub struct BuiltIn {
    /// Its transfers go to `<id>://...`.
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// Its transfers can be paused.
    pub pauses: bool,
    pub plugin: Arc<dyn Plugin>,
}

/// The daemon being put together.
pub struct Setup {
    /// The live configuration (IPC `config.set` changes it).
    pub config: Arc<RwLock<DaemonConfig>>,
    /// Where it's kept, if anywhere.
    pub config_path: Option<PathBuf>,
    pub identity: Identity,
    pub state_dir: PathBuf,
    pub node: NodeSlot,
    pub backend: BackendSlot,
    /// Becomes `true` when the daemon stops.
    pub shut: watch::Receiver<bool>,
    transports: Vec<Arc<dyn Transport>>,
    discoveries: Vec<Arc<dyn Discovery>>,
    addresses: Vec<Address>,
    runners: Vec<Runner>,
    shared: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
    pub(crate) methods: Vec<(String, Arc<dyn MethodHandler>)>,
    pub(crate) bridges: Vec<Arc<dyn TransferBridge>>,
    pub(crate) plugins: Vec<BuiltIn>,
}

impl Setup {
    pub fn new(
        config: Arc<RwLock<DaemonConfig>>,
        config_path: Option<PathBuf>,
        identity: Identity,
        state_dir: PathBuf,
        shut: watch::Receiver<bool>,
    ) -> Self {
        Self {
            config,
            config_path,
            identity,
            state_dir,
            node: NodeSlot::default(),
            backend: BackendSlot::default(),
            shut,
            transports: Vec::new(),
            discoveries: Vec::new(),
            addresses: Vec::new(),
            runners: Vec::new(),
            shared: HashMap::new(),
            methods: Vec::new(),
            bridges: Vec::new(),
            plugins: Vec::new(),
        }
    }

    /// The configuration as it is now.
    pub fn config(&self) -> DaemonConfig {
        self.config.read().unwrap().clone()
    }

    /// Reach other devices this way too.
    pub fn transport(&mut self, t: impl Transport + 'static) {
        tracing::info!(transport = t.name(), "registered");
        self.transports.push(Arc::new(t));
    }

    /// Find other devices this way too.
    pub fn discovery(&mut self, d: Arc<dyn Discovery>) {
        tracing::info!(discovery = d.name(), "registered");
        self.discoveries.push(d);
    }

    /// Tell others we can be reached at `address`, besides where we listen.
    pub fn advertise(&mut self, address: Address) {
        self.addresses.push(address);
    }

    /// Serve the IPC methods starting with `prefix`.
    pub fn methods(&mut self, prefix: &str, handler: Arc<dyn MethodHandler>) {
        self.methods.push((prefix.to_string(), handler));
    }

    pub fn plugin(&mut self, plugin: BuiltIn) {
        self.plugins.push(plugin);
    }

    /// Run `task` once the node is up. It must return soon after the flag
    /// it's given becomes `true`.
    pub fn run<F>(&mut self, task: impl FnOnce(Node, watch::Receiver<bool>) -> F + Send + 'static)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.runners
            .push(Box::new(|node, shut| Box::pin(task(node, shut))));
    }

    /// Hand something to the modules registered after this one.
    pub fn share<T: Any + Send + Sync>(&mut self, value: T) {
        self.shared.insert(TypeId::of::<T>(), Box::new(value));
    }

    /// What a module registered before this one shared, if it's there and on.
    pub fn shared<T: Any + Clone>(&self) -> Option<T> {
        self.shared.get(&TypeId::of::<T>())?.downcast_ref().cloned()
    }

    /// Register `modules` and start the node with what they added.
    pub(crate) async fn start(
        &mut self,
        mut builder: NodeBuilder,
        modules: &[&dyn Module],
    ) -> Result<(Node, Vec<JoinHandle<()>>)> {
        for raw in self.config().node.advertise_addresses {
            match Address::new(raw.clone()) {
                Ok(a) => self.advertise(a),
                Err(e) => tracing::warn!(address = %raw, "ignoring invalid advertise address: {e}"),
            }
        }
        for m in modules {
            m.register(self).await?;
        }
        for t in self.transports.drain(..) {
            builder = builder.transport(t);
        }
        for d in &self.discoveries {
            builder = builder.discovery(d.clone());
        }
        for a in self.addresses.drain(..) {
            builder = builder.advertise(a);
        }
        let node = builder.start().await?;
        let _ = self.node.set(node.clone());
        let tasks = self.runners.drain(..);
        let tasks = tasks
            .map(|run| tokio::spawn(run(node.clone(), self.shut.clone())))
            .collect();
        Ok((node, tasks))
    }

    /// The ways to find devices, as IPC uses them.
    pub(crate) fn discovery_set(&self) -> DiscoverySet {
        let mut set = DiscoverySet::default();
        for d in &self.discoveries {
            set.add(d.clone());
        }
        set
    }
}
