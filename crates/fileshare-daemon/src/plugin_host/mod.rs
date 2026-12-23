//! Plugins (`docs/PLUGINS.md`): other kinds of transfers than FileShare's
//! own. Some are built in ([`BuiltIn`]) and run in this process, the user
//! installs others, which are programs, started and watched here; both are
//! talked to in the same way. Nothing of an installed plugin runs before the
//! user has seen what it is and said yes: `plugin.fetch` gets a package and
//! tells what's in it, `plugin.install` takes it. Phones have only what's
//! built in.

use crate::{
    config::DaemonConfig,
    module::{Module, NodeSlot, Setup},
};
use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, TransferSummary},
    manifest::TransferId,
    store::Status,
    transport::AsyncLink,
    Identity,
};
use fileshare_ipc::{
    codes, methods,
    plugin::{self, Manifest, Plugin, PluginLink, PluginSettings, View},
    AcceptParams, IpcError, MethodHandler, Result, SendParams, TransferBridge, TransferIdParams,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    process::Child,
    sync::{broadcast, watch},
    task::JoinHandle,
    time::timeout,
};

mod link;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod package;

/// How long a plugin has to finish up when told to stop.
const STOP_WITHIN: Duration = Duration::from_secs(3);
/// How often the configuration is compared with what a plugin was told.
const TICK: Duration = Duration::from_secs(2);
const RESTART_AFTER: Duration = Duration::from_secs(1);
const RESTART_AFTER_MAX: Duration = Duration::from_secs(300);

type Transfers = HashMap<TransferId, Option<(String, TransferSummary)>>;

/// What the running plugins share.
struct Shared {
    dir: PathBuf,
    /// Where the daemon serves its clients, for plugins that use FileShare.
    endpoint: String,
    cfg: Arc<RwLock<DaemonConfig>>,
    events: broadcast::Sender<Event>,
    /// Every transfer the plugins told of, with the plugin's id. `None` once
    /// the user removed it: word of it may still be on its way.
    transfers: Mutex<Transfers>,
    shut: watch::Receiver<bool>,
}

#[derive(Default)]
struct Slot {
    link: Option<Arc<PluginLink>>,
    problem: Option<String>,
}

/// Where a plugin runs.
#[derive(Clone)]
enum Runs {
    Here(Arc<dyn Plugin>),
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Installed,
}

struct Running {
    manifest: Manifest,
    runs: Runs,
    slot: Arc<Mutex<Slot>>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

pub struct Plugins {
    shared: Arc<Shared>,
    identity: Identity,
    node: NodeSlot,
    hall: link::Hall,
    all: Mutex<BTreeMap<String, Running>>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fetched: package::Fetched,
}

/// The plugins, built in ([`Setup::plugin`]) and installed. Registered after
/// the modules that bring some.
pub struct Host {
    pub endpoint: String,
}

#[async_trait]
impl Module for Host {
    async fn register(&self, setup: &mut Setup) -> fileshare_core::Result<()> {
        let plugins = Arc::new(Plugins {
            shared: Arc::new(Shared {
                dir: setup.state_dir.join("plugins"),
                endpoint: self.endpoint.clone(),
                cfg: setup.config.clone(),
                events: broadcast::channel(4096).0,
                transfers: Mutex::default(),
                shut: setup.shut.clone(),
            }),
            identity: setup.identity.clone(),
            node: setup.node.clone(),
            hall: Default::default(),
            all: Mutex::default(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            fetched: Default::default(),
        });
        setup.transport(link::ThroughPlugins(plugins.clone()));
        setup.methods("plugin.", plugins.clone());
        setup.bridges.push(plugins.clone());
        let built_in = std::mem::take(&mut setup.plugins);
        setup.run(|_, _| async move {
            for p in built_in {
                let about = Manifest {
                    id: p.id.into(),
                    name: p.name.into(),
                    version: env!("CARGO_PKG_VERSION").into(),
                    description: p.description.into(),
                    homepage: None,
                    pauses: p.pauses,
                    program: PathBuf::new(),
                };
                plugins.launch(about, Runs::Here(p.plugin));
            }
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            plugins.launch_installed();
        });
        Ok(())
    }
}

impl Plugins {
    fn launch(&self, manifest: Manifest, runs: Runs) {
        let (stop, stopped) = watch::channel(false);
        let slot = Arc::<Mutex<Slot>>::default();
        let run = keep_running(
            self.shared.clone(),
            manifest.clone(),
            runs.clone(),
            slot.clone(),
            stopped,
        );
        let id = manifest.id.clone();
        let entry = Running {
            manifest,
            runs,
            slot,
            stop,
            task: tokio::spawn(run),
        };
        self.all.lock().unwrap().insert(id, entry);
    }

    fn link(&self, id: &str) -> Result<Arc<PluginLink>> {
        let all = self.all.lock().unwrap();
        let p = all
            .get(id)
            .ok_or_else(|| IpcError::NotFound(format!("There's no plugin {id:?}.")))?;
        let slot = p.slot.lock().unwrap();
        slot.link.clone().ok_or_else(|| {
            let starting = format!("{} is starting.", p.manifest.name);
            IpcError::Protocol(slot.problem.clone().unwrap_or(starting))
        })
    }

    /// The plugin doing a transfer.
    fn owner(&self, id: TransferId) -> Result<Arc<PluginLink>> {
        let plugin = self.shared.known(id).map(|(plugin, _)| plugin);
        self.link(&plugin.ok_or_else(|| not_found(id))?)
    }

    async fn tell(&self, method: &str, id: TransferId) -> Result<()> {
        self.owner(id)?
            .call::<bool>(method, TransferIdParams { id })
            .await?;
        Ok(())
    }

    // ---- IPC ----------------------------------------------------------------

    async fn list(&self) -> Vec<Listed> {
        let about = |p: &Running| (p.manifest.clone(), matches!(p.runs, Runs::Here(_)));
        let all: Vec<_> = self.all.lock().unwrap().values().map(about).collect();
        let views = all.into_iter().map(|(manifest, built_in)| async move {
            let view = match self.link(&manifest.id) {
                Ok(link) => timeout(Duration::from_secs(5), link.call(plugin::VIEW, ()))
                    .await
                    .unwrap_or(Err(IpcError::Timeout)),
                Err(e) => Err(e),
            };
            let view = view.unwrap_or_else(|e| View {
                problem: Some(match e {
                    IpcError::Timeout => format!("{} isn't answering.", manifest.name),
                    e => e.to_string(),
                }),
                ..View::default()
            });
            Listed {
                manifest,
                built_in,
                view,
            }
        });
        futures::future::join_all(views).await
    }
}

fn not_found(id: TransferId) -> IpcError {
    IpcError::NotFound(format!("transfer {id} not found"))
}

// ---- running ----------------------------------------------------------------

impl Shared {
    fn settings(&self) -> PluginSettings {
        let c = self.cfg.read().unwrap();
        PluginSettings {
            name: (c.node.display_name.clone())
                .or_else(fileshare_ipc::hostname)
                .unwrap_or_else(|| "FileShare".into()),
            download_dir: c.resolve_dirs().1,
        }
    }

    fn known(&self, id: TransferId) -> Option<(String, TransferSummary)> {
        self.transfers.lock().unwrap().get(&id)?.clone()
    }

    /// Something happened to a transfer of `plugin`.
    fn saw(&self, plugin: &str, ev: Event) {
        let mut all = self.transfers.lock().unwrap();
        match &ev {
            Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                let known = all
                    .entry(transfer.id)
                    .or_insert_with(|| Some((plugin.to_string(), transfer.clone())));
                match known {
                    Some((_, summary)) => *summary = transfer.clone(),
                    None => return,
                }
            }
            Event::Progress {
                id,
                bytes_done,
                bytes_total,
            } => {
                if let Some(Some((_, summary))) = all.get_mut(id) {
                    summary.bytes_done = *bytes_done;
                    summary.bytes_total = *bytes_total;
                }
            }
            // The plugin may show it again later.
            Event::TransferRemoved { id } => {
                if all.remove(id).flatten().is_none() {
                    return;
                }
            }
            Event::FileCompleted { .. } | Event::Warning { .. } => {}
            // Not for a plugin to say.
            _ => return,
        }
        let _ = self.events.send(ev);
    }

    /// The plugin stopped: so did its transfers.
    fn fail(&self, plugin: &str, reason: &str) {
        let mut all = self.transfers.lock().unwrap();
        for (_, summary) in all.values_mut().flatten().filter(|(p, _)| p == plugin) {
            if summary.status.is_terminal() {
                continue;
            }
            summary.status = Status::Failed {
                reason: reason.to_string(),
            };
            let transfer = summary.clone();
            let _ = self.events.send(Event::TransferUpdated { transfer });
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn forget(&self, plugin: &str) {
        for known in self.transfers.lock().unwrap().values_mut() {
            if known.as_ref().is_some_and(|(p, _)| p == plugin) {
                *known = None;
            }
        }
    }
}

/// Run a plugin until told to stop, again whenever it ends.
async fn keep_running(
    shared: Arc<Shared>,
    manifest: Manifest,
    runs: Runs,
    slot: Arc<Mutex<Slot>>,
    mut stop: watch::Receiver<bool>,
) {
    let mut shut = shared.shut.clone();
    let mut stop = std::pin::pin!(async move {
        // An error is the other end gone: time to stop as well.
        tokio::select! {
            _ = stop.wait_for(|s| *s) => {}
            _ = shut.wait_for(|s| *s) => {}
        }
    });
    let name = &manifest.name;
    let mut again = RESTART_AFTER;
    loop {
        let started = Instant::now();
        let ended = run_once(&shared, &manifest, &runs, &slot, stop.as_mut()).await;
        slot.lock().unwrap().link = None;
        shared.fail(&manifest.id, &format!("{name} stopped."));
        let why = match ended {
            Ok(None) => return,
            Ok(Some(why)) => why,
            Err(e) => e.to_string(),
        };
        tracing::warn!(plugin = manifest.id, "plugin stopped: {why}");
        slot.lock().unwrap().problem =
            Some(format!("{name} stopped ({why}). It's started again soon."));
        if started.elapsed() > RESTART_AFTER_MAX {
            again = RESTART_AFTER;
        }
        tokio::select! {
            _ = stop.as_mut() => return,
            _ = tokio::time::sleep(again) => {}
        }
        again = (again * 2).min(RESTART_AFTER_MAX);
    }
}

/// How a plugin that closed the connection, or was asked to, ended.
async fn ended(child: Option<Child>) -> String {
    if let Some(mut child) = child {
        match timeout(STOP_WITHIN, child.wait()).await {
            Ok(Ok(status)) => return status.to_string(),
            _ => drop(child.kill().await),
        }
    }
    "it closed the connection".into()
}

/// `None` when told to stop, else how it ended.
async fn run_once(
    shared: &Shared,
    manifest: &Manifest,
    runs: &Runs,
    slot: &Mutex<Slot>,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<Option<String>> {
    let id = &manifest.id;
    let (stream, child): (Box<dyn AsyncLink>, _) = match runs {
        Runs::Here(plugin) => {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            tokio::spawn(plugin::serve(plugin.clone(), theirs));
            (Box::new(ours), None)
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        Runs::Installed => {
            let (stream, child) = package::start(shared, manifest)?;
            (Box::new(stream), Some(child))
        }
    };
    let (tx, mut events) = broadcast::channel(4096);
    let mut told = shared.settings();
    let link = tokio::select! {
        _ = stop.as_mut() => return Ok(None),
        link = PluginLink::open(stream, tx, &told) => match link {
            Ok(link) => Arc::new(link),
            Err(e) if child.is_none() => return Err(e),
            Err(_) => return Ok(Some(ended(child).await)),
        },
    };
    *slot.lock().unwrap() = Slot {
        link: Some(link.clone()),
        problem: None,
    };
    let mut tick = tokio::time::interval(TICK);
    let stopped = loop {
        tokio::select! {
            // What it still said comes before its end.
            biased;
            ev = events.recv() => match ev {
                Ok(ev) => shared.saw(id, ev),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(plugin = id, "missed {n} events");
                }
                Err(broadcast::error::RecvError::Closed) => break false,
            },
            _ = stop.as_mut() => break true,
            _ = link.closed() => break false,
            _ = tick.tick() => {
                let now = shared.settings();
                if now != told {
                    link.call::<bool>(plugin::CONFIGURE, &now).await?;
                    told = now;
                }
            }
        }
    };
    // Its stdin closes with the link, which is what tells it to finish.
    slot.lock().unwrap().link = None;
    drop(link);
    let how = ended(child).await;
    Ok((!stopped).then_some(how))
}

#[async_trait]
impl TransferBridge for Plugins {
    fn name(&self) -> &'static str {
        "Plugin"
    }

    fn handles(&self, to: &str) -> bool {
        let id = to.split_once("://").map(|(id, _)| id.to_ascii_lowercase());
        id.is_some_and(|id| self.all.lock().unwrap().contains_key(&id))
    }

    fn owns(&self, id: TransferId) -> bool {
        self.shared.known(id).is_some()
    }

    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.shared.events.subscribe()
    }

    async fn list(&self) -> Result<Vec<TransferSummary>> {
        let all = self.shared.transfers.lock().unwrap();
        Ok(all.values().flatten().map(|(_, s)| s.clone()).collect())
    }

    async fn get(&self, id: TransferId) -> Result<TransferSummary> {
        let known = self.shared.known(id);
        known.map(|(_, s)| s).ok_or_else(|| not_found(id))
    }

    async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
        let plugin = to.split_once("://").map(|(id, _)| id.to_ascii_lowercase());
        let plugin = plugin.unwrap_or_default();
        let link = self.link(&plugin)?;
        // The plugin runs in a folder of its own.
        let paths = paths.iter().map(std::path::absolute);
        let params = SendParams {
            to,
            paths: paths.collect::<io::Result<_>>()?,
            message: None,
            from_identity: None,
        };
        let sent: TransferSummary = link.call(methods::SEND, params).await?;
        let id = sent.id;
        if !sent.peer_fingerprint.starts_with(&format!("{plugin}://")) {
            // It let FileShare itself send them.
            return Ok(id);
        }
        // Unless word of it was faster.
        let mut all = self.shared.transfers.lock().unwrap();
        all.entry(id).or_insert_with(|| Some((plugin, sent)));
        Ok(id)
    }

    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()> {
        let params = AcceptParams {
            id,
            files: None,
            dest_dir: dest,
        };
        let link = self.owner(id)?;
        link.call::<bool>(methods::ACCEPT, params).await?;
        Ok(())
    }

    fn pauses(&self, id: TransferId) -> bool {
        let known = self.shared.known(id);
        let all = self.all.lock().unwrap();
        known.is_some_and(|(plugin, _)| all.get(&plugin).is_some_and(|p| p.manifest.pauses))
    }

    async fn pause(&self, id: TransferId) -> Result<()> {
        self.tell(methods::PAUSE, id).await
    }

    async fn resume(&self, id: TransferId) -> Result<()> {
        self.tell(methods::RESUME, id).await
    }

    async fn reject(&self, id: TransferId) -> Result<()> {
        self.tell(methods::REJECT, id).await
    }

    async fn cancel(&self, id: TransferId) -> Result<()> {
        self.tell(methods::CANCEL, id).await
    }

    async fn retry(&self, id: TransferId) -> Result<()> {
        self.tell(methods::RETRY, id).await
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        // It may have been restarted since, and know nothing of this one.
        match self.tell(methods::REMOVE, id).await {
            Err(e) if !self.get(id).await?.status.is_terminal() => return Err(e),
            _ => {}
        }
        let was = self.shared.transfers.lock().unwrap().insert(id, None);
        if was.flatten().is_some() {
            let _ = self.shared.events.send(Event::TransferRemoved { id });
        }
        Ok(())
    }
}

/// A plugin and what it shows.
#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    manifest: Manifest,
    /// Part of FileShare: it can't be removed.
    built_in: bool,
    view: View,
}

fn params<T: DeserializeOwned>(v: serde_json::Value) -> Result<T> {
    serde_json::from_value(v).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

#[async_trait]
impl MethodHandler for Plugins {
    async fn call(&self, method: &str, p: serde_json::Value) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        struct Act {
            id: String,
            #[serde(flatten)]
            act: plugin::Act,
        }
        match method {
            "plugin.list" => Ok(serde_json::to_value(self.list().await)?),
            plugin::ACT => {
                let Act { id, act } = params(p)?;
                self.link(&id)?.call::<bool>(plugin::ACT, act).await?;
                Ok(serde_json::Value::Null)
            }
            plugin::SIGN => {
                let plugin::Sign { id, data } = params(p)?;
                let sig = self.identity.sign(&plugin::signed(&id, &data));
                Ok(serde_json::to_value(sig.to_vec())?)
            }
            plugin::LINK => {
                let plugin::Incoming { id, from, relayed } = params(p)?;
                let node = self.node.get().cloned();
                let node = node.ok_or_else(|| IpcError::Protocol("still starting".into()))?;
                let guest = self.hall.expect().await?;
                let door = guest.door.clone();
                tokio::spawn(async move {
                    let link = match guest.arrive().await {
                        Ok(stream) => link::link(&id, &from, relayed, stream),
                        Err(e) => return tracing::debug!(id, "no connection from {from}: {e}"),
                    };
                    if let Err(e) = node.accept_link(link).await {
                        tracing::info!(id, "FileShare session with {from} ended: {e}");
                    }
                });
                Ok(serde_json::to_value(door)?)
            }
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            "plugin.fetch" => {
                #[derive(Deserialize)]
                struct Fetch {
                    from: String,
                }
                let offer = self.fetch(params::<Fetch>(p)?.from).await?;
                Ok(serde_json::to_value(offer)?)
            }
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            "plugin.install" => {
                #[derive(Deserialize)]
                struct Install {
                    token: u64,
                }
                self.install(params::<Install>(p)?.token).await?;
                Ok(serde_json::Value::Null)
            }
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            "plugin.remove" => {
                #[derive(Deserialize)]
                struct Remove {
                    id: String,
                }
                self.remove_plugin(params::<Remove>(p)?.id).await?;
                Ok(serde_json::Value::Null)
            }
            other => Err(IpcError::Rpc {
                code: codes::METHOD_NOT_FOUND,
                message: format!("unknown method {other:?}"),
            }),
        }
    }
}
