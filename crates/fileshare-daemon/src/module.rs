//! What the daemon is made of. Each way to reach other devices, to find
//! them and to move files to other apps is a [`Module`] that adds itself to
//! the daemon while it starts, if it's on. The built-in ones are in
//! [`crate::modules`];
//! a program with more of its own hands them to [`crate::run_daemon_with`]
//! or [`crate::start_embedded_with`].

use crate::{config::DaemonConfig, module_host::Runs};
use async_trait::async_trait;
use fileshare_core::{
    discovery::{Discovery, DiscoverySet},
    engine::{change::Changers, Node, NodeBuilder},
    hidden::Circle,
    transport::{Address, Transport},
    Identity, Result,
};
use fileshare_ipc::{
    module::{Guest, Manifest},
    Backend, MethodHandler, TransferBridge,
};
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
    /// What it is, as added modules say in their `module.json`
    /// ([`Manifest::built_in`]).
    fn about(&self) -> Manifest;
    /// Its switch in the configuration, if it has one.
    fn setting(&self) -> Option<&'static str> {
        None
    }
    /// Whether something in the configuration needs it.
    fn on(&self, cfg: &DaemonConfig) -> bool {
        self.setting().is_none_or(|key| cfg.is_on(key))
    }
    /// It notices being turned on and off, so it's registered either way.
    /// Others are only if they're on when the daemon starts.
    fn follows(&self) -> bool {
        false
    }
    /// Add to `setup` what this module does. An error keeps the daemon from
    /// starting.
    async fn register(&self, setup: &mut Setup) -> Result<()>;
}

/// A module like those users add, compiled in instead: the same code, native
/// and with nothing to unpack. It's run, asked and limited in the same way.
pub struct Compiled {
    /// Its `module.json`.
    pub about: &'static str,
    /// What its `main` does.
    pub main: fn() -> Main,
}

pub type Main = Pin<Box<dyn Future<Output = fileshare_ipc::Result<()>>>>;

#[async_trait]
impl Module for Compiled {
    fn about(&self) -> Manifest {
        serde_json::from_str(self.about).expect("a module.json")
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        setup.runs(Runs::Compiled(self.main));
        Ok(())
    }
}

/// A module that's part of this program.
#[derive(Clone)]
pub(crate) struct BuiltIn {
    pub module: Arc<dyn Module>,
    /// How it's run, if it's one like users add, or a [`Guest`].
    pub runs: Option<Runs>,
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
    /// What changes files that are sent and received. More can be added, and
    /// removed, at any time.
    pub changers: Arc<Changers>,
    /// Whom this device recognises nearby, and whether strangers may see it.
    pub circle: Arc<Circle>,
    transports: Vec<Arc<dyn Transport>>,
    discoveries: Vec<Arc<dyn Discovery>>,
    addresses: Vec<Address>,
    runners: Vec<Runner>,
    shared: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
    pub(crate) methods: Vec<(String, Arc<dyn MethodHandler>)>,
    pub(crate) bridges: Vec<Arc<dyn TransferBridge>>,
    pub(crate) modules: Vec<BuiltIn>,
}

impl Setup {
    pub fn new(
        config: Arc<RwLock<DaemonConfig>>,
        config_path: Option<PathBuf>,
        identity: Identity,
        state_dir: PathBuf,
        shut: watch::Receiver<bool>,
    ) -> Self {
        let circle = Circle::default();
        circle.set_open(config.read().unwrap().discovery.discoverable);
        Self {
            config,
            config_path,
            identity,
            state_dir,
            node: NodeSlot::default(),
            backend: BackendSlot::default(),
            shut,
            changers: Arc::default(),
            circle: Arc::new(circle),
            transports: Vec::new(),
            discoveries: Vec::new(),
            addresses: Vec::new(),
            runners: Vec::new(),
            shared: HashMap::new(),
            methods: Vec::new(),
            bridges: Vec::new(),
            modules: Vec::new(),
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

    /// The module being registered moves files to and from something that
    /// isn't FileShare, or has something to show.
    pub fn guest(&mut self, guest: Arc<dyn Guest>) {
        self.runs(Runs::Here(guest));
    }

    fn runs(&mut self, runs: Runs) {
        let me = self.modules.last_mut().expect("called while registering");
        me.runs = Some(runs);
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

    /// Register `modules`, those that are on.
    pub(crate) async fn add(&mut self, modules: Vec<Arc<dyn Module>>) -> Result<()> {
        for module in modules {
            self.modules.push(BuiltIn {
                module: module.clone(),
                runs: None,
            });
            if module.follows() || module.on(&self.config()) {
                module.register(self).await?;
            }
        }
        Ok(())
    }

    /// Start the node with what the modules added.
    pub(crate) async fn start(
        &mut self,
        mut builder: NodeBuilder,
    ) -> Result<(Node, Vec<JoinHandle<()>>)> {
        for raw in self.config().node.advertise_addresses {
            match Address::new(raw.clone()) {
                Ok(a) => self.advertise(a),
                Err(e) => tracing::warn!(address = %raw, "ignoring invalid advertise address: {e}"),
            }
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
        let node = builder
            .changers(self.changers.clone())
            .circle(self.circle.clone())
            .start()
            .await?;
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
