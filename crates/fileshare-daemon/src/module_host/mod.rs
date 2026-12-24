//! The modules users see (`docs/MODULES.md`): other kinds of transfers than
//! FileShare's own. Some are built in ([`BuiltIn`]), the user adds others,
//! which are WebAssembly run here ([`wasm`]), or compiled in
//! ([`crate::module::Compiled`]); all are talked to in the same way. Nothing of an added module runs before the user has seen what it is
//! and what it wants to do, and said yes: `module.fetch` gets a package and
//! tells what's in it, `module.install` takes it.
//!
//! App stores want everything an app can do to be in the app they look at.
//! There (feature `app-store`) modules come with the app, and none are added.

use crate::{
    config::DaemonConfig,
    module::{BackendSlot, BuiltIn, Main, NodeSlot, Setup},
};
use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, TransferSummary},
    manifest::TransferId,
    store::Status,
    transport::Address,
    Identity,
};
use fileshare_ipc::{
    codes, methods,
    module::{self, doors, Capability, Guest, GuestLink, Manifest, ModuleSettings, Stream, View},
    AcceptParams, IpcError, MethodHandler, Result, SendParams, TransferBridge, TransferIdParams,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    sync::{broadcast, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

mod desk;
mod files;
mod link;
mod package;
mod running;
mod wasm;

use desk::Desk;

/// How long a module has to finish up when told to stop.
const STOP_WITHIN: Duration = Duration::from_secs(3);
/// How long one has to start.
const START_WITHIN: Duration = Duration::from_secs(30);
/// How often the configuration is compared with what a module was told.
const TICK: Duration = Duration::from_secs(2);
const RESTART_AFTER: Duration = Duration::from_secs(1);
const RESTART_AFTER_MAX: Duration = Duration::from_secs(300);

type Transfers = HashMap<TransferId, Option<(String, TransferSummary)>>;

/// What the running modules share.
struct Shared {
    dir: PathBuf,
    backend: BackendSlot,
    cfg: Arc<RwLock<DaemonConfig>>,
    events: broadcast::Sender<Event>,
    /// Every transfer the modules told of, with the module's id. `None` once
    /// the user removed it: word of it may still be on its way.
    transfers: Mutex<Transfers>,
    node: NodeSlot,
    /// Where this device can be reached through each.
    reachable: Mutex<HashMap<String, Vec<Address>>>,
    shut: watch::Receiver<bool>,
}

#[derive(Default)]
struct Slot {
    live: Option<Arc<Live>>,
    problem: Option<String>,
}

/// A module that answers.
struct Live {
    link: GuestLink,
    /// Of one that has only the files it's given.
    desk: Option<Arc<Desk>>,
}

impl Live {
    /// Let it use something of the user's. Where that is, as it sees it.
    fn give(&self, path: &Path, write: bool) -> Result<PathBuf> {
        Ok(match &self.desk {
            Some(desk) => desk.files.allow(path, write)?,
            None => std::path::absolute(path)?,
        })
    }
}

impl std::ops::Deref for Live {
    type Target = GuestLink;
    fn deref(&self) -> &GuestLink {
        &self.link
    }
}

/// Where a module comes from.
#[derive(Clone)]
pub(crate) enum Runs {
    /// Built in.
    Here(Arc<dyn Guest>),
    /// Like one the user could add, but compiled in.
    Compiled(fn() -> Main),
    /// Its package came with the app.
    Bundled(PathBuf),
    /// The user added its package.
    Added(PathBuf),
}

struct Running {
    manifest: Manifest,
    runs: Runs,
    slot: Arc<Mutex<Slot>>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

pub struct Modules {
    shared: Arc<Shared>,
    identity: Identity,
    built_in: Vec<BuiltIn>,
    /// Packages that came with the app.
    bundled: Option<PathBuf>,
    /// Those that run, by their id.
    all: Mutex<BTreeMap<String, Running>>,
    fetched: package::Fetched,
}

/// Take care of the modules: those built in, which are registered by now, the
/// ones in the folder `bundled`, which came with the app, and added ones.
pub(crate) fn host(setup: &mut Setup, bundled: Option<PathBuf>) {
    let modules = Arc::new(Modules {
        shared: Arc::new(Shared {
            dir: setup.state_dir.join("modules"),
            backend: setup.backend.clone(),
            cfg: setup.config.clone(),
            events: broadcast::channel(4096).0,
            transfers: Mutex::default(),
            node: setup.node.clone(),
            reachable: Mutex::default(),
            shut: setup.shut.clone(),
        }),
        identity: setup.identity.clone(),
        built_in: std::mem::take(&mut setup.modules),
        bundled,
        all: Mutex::default(),
        fetched: Default::default(),
    });
    setup.transport(link::ThroughModules(modules.clone()));
    setup.discovery(Arc::new(link::ThroughModules(modules.clone())));
    setup.methods("module.", modules.clone());
    setup.bridges.push(modules.clone());
    setup.run(|_, _| async move {
        for b in &modules.built_in {
            if let Some(runs) = &b.runs {
                modules.launch(b.module.about(), runs.clone());
            }
        }
        modules.launch_added();
    });
}

impl Modules {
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

    fn link(&self, id: &str) -> Result<Arc<Live>> {
        let all = self.all.lock().unwrap();
        let p = all
            .get(id)
            .ok_or_else(|| IpcError::NotFound(format!("There's no module {id:?}.")))?;
        let slot = p.slot.lock().unwrap();
        slot.live.clone().ok_or_else(|| {
            let starting = format!("{} is starting.", p.manifest.name);
            IpcError::Protocol(slot.problem.clone().unwrap_or(starting))
        })
    }

    fn those_that_can(&self, what: Capability) -> Vec<String> {
        let all = self.all.lock().unwrap();
        let can = all.iter().filter(|(_, p)| p.manifest.can(what));
        can.map(|(id, _)| id.clone()).collect()
    }

    /// The module doing a transfer.
    fn owner(&self, id: TransferId) -> Result<Arc<Live>> {
        let module = self.shared.known(id).map(|(module, _)| module);
        self.link(&module.ok_or_else(|| not_found(id))?)
    }

    async fn tell(&self, method: &str, id: TransferId) -> Result<()> {
        self.owner(id)?
            .call::<bool>(method, TransferIdParams { id })
            .await?;
        Ok(())
    }

    // ---- IPC ----------------------------------------------------------------

    async fn list(&self) -> Vec<Listed> {
        let about = |p: &Running| (p.manifest.clone(), !matches!(p.runs, Runs::Added(_)));
        let running: Vec<_> = self.all.lock().unwrap().values().map(about).collect();
        let views = running.into_iter().map(|(manifest, built_in)| async move {
            let view = match self.link(&manifest.id) {
                Ok(link) => timeout(Duration::from_secs(5), link.call(module::VIEW, ()))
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
                on: true,
                view,
            }
        });
        let mut all = futures::future::join_all(views).await;
        let cfg = self.shared.cfg.read().unwrap();
        let quiet = self.built_in.iter().filter(|b| b.runs.is_none());
        all.extend(quiet.map(|b| Listed {
            manifest: b.module.about(),
            built_in: true,
            on: b.module.on(&cfg),
            view: View::default(),
        }));
        all.sort_by_key(|m| m.manifest.kind);
        all
    }
}

fn not_found(id: TransferId) -> IpcError {
    IpcError::NotFound(format!("transfer {id} not found"))
}

// ---- running ----------------------------------------------------------------

impl Shared {
    fn settings(&self) -> ModuleSettings {
        let c = self.cfg.read().unwrap();
        ModuleSettings {
            name: (c.node.display_name.clone())
                .or_else(fileshare_ipc::hostname)
                .unwrap_or_else(|| "FileShare".into()),
            download_dir: c.resolve_dirs().1,
        }
    }

    /// The settings as an added module gets them, with leave to use them.
    fn settings_for(&self, desk: Option<&Desk>) -> Result<ModuleSettings> {
        let mut s = self.settings();
        if let Some(desk) = desk {
            std::fs::create_dir_all(&s.download_dir)?;
            s.download_dir = desk.files.allow(&s.download_dir, true)?;
        }
        Ok(s)
    }

    /// Tell others that this device can be reached there through `module`.
    fn reachable(&self, module: &str, at: Vec<Address>) {
        let Some(node) = self.node.get().cloned() else {
            return;
        };
        let mut all = self.reachable.lock().unwrap();
        let before = all.insert(module.to_string(), at.clone());
        let before = before.unwrap_or_default();
        if before == at {
            return;
        }
        for a in &before {
            node.remove_advertised_address(a);
        }
        for a in at {
            node.add_advertised_address(a);
        }
        tokio::spawn(async move { node.announce().await });
    }

    fn known(&self, id: TransferId) -> Option<(String, TransferSummary)> {
        self.transfers.lock().unwrap().get(&id)?.clone()
    }

    /// Something happened to a transfer of `module`.
    fn saw(&self, module: &str, mut ev: Event) {
        // Added modules have a way of their own to write paths on Windows.
        let outside = |p: &mut PathBuf| *p = files::outside(p);
        match &mut ev {
            Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                let files = transfer.files.iter_mut();
                let kept = files.filter_map(|f| f.destination.as_mut());
                kept.chain(&mut transfer.dest_dir).for_each(outside);
            }
            Event::FileCompleted { path, .. } => outside(path),
            _ => {}
        }
        let mut all = self.transfers.lock().unwrap();
        match &ev {
            Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                let known = all
                    .entry(transfer.id)
                    .or_insert_with(|| Some((module.to_string(), transfer.clone())));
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
            // The module may show it again later.
            Event::TransferRemoved { id } => {
                if all.remove(id).flatten().is_none() {
                    return;
                }
            }
            Event::FileCompleted { .. } | Event::Warning { .. } => {}
            // Not for a module to say.
            _ => return,
        }
        let _ = self.events.send(ev);
    }

    /// The module stopped: so did its transfers.
    fn fail(&self, module: &str, reason: &str) {
        let mut all = self.transfers.lock().unwrap();
        for (_, summary) in all.values_mut().flatten().filter(|(p, _)| p == module) {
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

    fn forget(&self, module: &str) {
        for known in self.transfers.lock().unwrap().values_mut() {
            if known.as_ref().is_some_and(|(p, _)| p == module) {
                *known = None;
            }
        }
    }
}

/// Run a module until told to stop, again whenever it ends.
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
        shared.fail(&manifest.id, &format!("{name} stopped."));
        let why = match ended {
            Ok(None) => return,
            Ok(Some(why)) => why,
            Err(e) => e.to_string(),
        };
        tracing::warn!(module = manifest.id, "module stopped: {why}");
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

/// How a module that closed the connection, or was asked to, ended.
async fn ended(running: Option<running::Running>) -> String {
    if let Some(mut running) = running {
        if let Ok(how) = timeout(STOP_WITHIN, running.ended()).await {
            return how;
        }
        running.end();
        return running.ended().await;
    }
    "it closed the connection".into()
}

/// Start a module that's a program of its own, from its package or compiled
/// in, and wait for it to take FileShare's calls. `None` when told to stop.
async fn start(
    shared: &Shared,
    manifest: &Manifest,
    what: std::result::Result<&Path, fn() -> Main>,
    stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<Option<(Stream, Arc<Desk>, running::Running)>> {
    let failed = |e: String| IpcError::Protocol(e);
    let data = package::data_dir(&shared.dir, &manifest.id);
    std::fs::create_dir_all(&data)?;
    // A module may keep passwords there.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700))?;
    }
    let (tx, calls) = oneshot::channel();
    let desk = Arc::new(Desk {
        manifest: manifest.clone(),
        package: what.map(Path::to_owned).unwrap_or_default(),
        files: Default::default(),
        backend: shared.backend.clone(),
        calls: Mutex::new(Some(tx)),
        runtime: tokio::runtime::Handle::current(),
    });
    let mut running = match what {
        Ok(package) => {
            let (from, kept) = (package.to_owned(), shared.dir.clone());
            let id = manifest.id.clone();
            let ready = tokio::task::spawn_blocking(move || wasm::prepare(&from, &kept, &id));
            let ready = ready.await.map_err(|e| failed(e.to_string()))?;
            let ready = ready.map_err(|e| failed(format!("its program is broken: {e:#}")))?;
            wasm::start(ready, desk.clone(), data)?
        }
        Err(main) => running::compiled(main, desk.clone(), data)?,
    };
    let started = tokio::select! {
        Ok(calls) = calls => return Ok(Some((calls, desk, running))),
        how = running.ended() => return Err(failed(how)),
        () = tokio::time::sleep(START_WITHIN) => Err(failed("it doesn't answer".into())),
        () = stop => Ok(None),
    };
    running.end();
    running.ended().await;
    started
}

/// `None` when told to stop, else how it ended. It's gone by then, and its
/// files are free.
async fn run_once(
    shared: &Shared,
    manifest: &Manifest,
    runs: &Runs,
    slot: &Mutex<Slot>,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<Option<String>> {
    let (stream, desk, running): (Stream, _, _) = match runs {
        Runs::Here(guest) => {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            tokio::spawn(module::serve(guest.clone(), theirs));
            (Box::new(ours), None, None)
        }
        Runs::Compiled(main) => match start(shared, manifest, Err(*main), stop.as_mut()).await? {
            Some((stream, _, running)) => (stream, None, Some(running)),
            None => return Ok(None),
        },
        Runs::Bundled(package) | Runs::Added(package) => {
            match start(shared, manifest, Ok(package), stop.as_mut()).await? {
                Some((stream, desk, running)) => (stream, Some(desk), Some(running)),
                None => return Ok(None),
            }
        }
    };
    let stopped = attend(shared, manifest, slot, stream, desk, stop).await;
    // The stream closes with the link, which is what tells it to finish.
    slot.lock().unwrap().live = None;
    shared.reachable(&manifest.id, Vec::new());
    let how = ended(running).await;
    Ok((!stopped?).then_some(how))
}

/// Talk to a module until it closes the stream, or until told to stop:
/// `true` then.
async fn attend(
    shared: &Shared,
    manifest: &Manifest,
    slot: &Mutex<Slot>,
    stream: Stream,
    desk: Option<Arc<Desk>>,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<bool> {
    let id = &manifest.id;
    let (tx, mut events) = broadcast::channel(4096);
    let mut told = shared.settings();
    let first = shared.settings_for(desk.as_deref())?;
    let link = tokio::select! {
        _ = stop.as_mut() => return Ok(true),
        link = GuestLink::open(stream, tx, manifest, &first) => match link {
            Ok(link) => link,
            // How it ended says more.
            Err(IpcError::Closed) => return Ok(false),
            Err(e) => return Err(e),
        },
    };
    let link = Arc::new(Live { link, desk });
    *slot.lock().unwrap() = Slot {
        live: Some(link.clone()),
        problem: None,
    };
    if manifest.can(Capability::Discover) {
        // It missed what was announced before.
        if let Some(node) = shared.node.get().cloned() {
            tokio::spawn(async move { node.announce().await });
        }
    }
    let mut tick = tokio::time::interval(TICK);
    loop {
        tokio::select! {
            // What it still said comes before its end.
            biased;
            ev = events.recv() => match ev {
                Ok(ev) => shared.saw(id, ev),
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(module = id, "missed {n} events");
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(false),
            },
            _ = stop.as_mut() => return Ok(true),
            _ = link.closed() => return Ok(false),
            _ = tick.tick() => {
                let now = shared.settings();
                if now != told {
                    let settings = shared.settings_for(link.desk.as_deref())?;
                    link.call::<bool>(module::CONFIGURE, settings).await?;
                    told = now;
                }
            }
        }
    }
}

#[async_trait]
impl TransferBridge for Modules {
    fn name(&self) -> &'static str {
        "Module"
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
        let module = to.split_once("://").map(|(id, _)| id.to_ascii_lowercase());
        let module = module.unwrap_or_default();
        let link = self.link(&module)?;
        let paths = paths.iter().map(|p| link.give(p, false));
        let params = SendParams {
            to,
            paths: paths.collect::<Result<_>>()?,
            message: None,
            from_identity: None,
        };
        let sent: TransferSummary = link.call(methods::SEND, params).await?;
        let id = sent.id;
        if !sent.peer_fingerprint.starts_with(&format!("{module}://")) {
            // It let FileShare itself send them.
            return Ok(id);
        }
        // Unless word of it was faster.
        let mut all = self.shared.transfers.lock().unwrap();
        all.entry(id).or_insert_with(|| Some((module, sent)));
        Ok(id)
    }

    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()> {
        let link = self.owner(id)?;
        let dest = dest.map(|d| {
            std::fs::create_dir_all(&d)?;
            link.give(&d, true)
        });
        let params = AcceptParams {
            id,
            files: None,
            dest_dir: dest.transpose()?,
        };
        link.call::<bool>(methods::ACCEPT, params).await?;
        Ok(())
    }

    fn pauses(&self, id: TransferId) -> bool {
        let known = self.shared.known(id);
        let all = self.all.lock().unwrap();
        known.is_some_and(|(module, _)| {
            all.get(&module)
                .is_some_and(|p| p.manifest.can(Capability::Pause))
        })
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

/// A module and what it shows.
#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    manifest: Manifest,
    /// Part of FileShare: it can't be removed.
    built_in: bool,
    /// As the configuration has it. Some take that up only when FileShare
    /// starts.
    on: bool,
    view: View,
}

fn params<T: DeserializeOwned>(v: serde_json::Value) -> Result<T> {
    serde_json::from_value(v).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

#[async_trait]
impl MethodHandler for Modules {
    async fn call(&self, method: &str, p: serde_json::Value) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        struct Act {
            id: String,
            #[serde(flatten)]
            act: module::Act,
        }
        match method {
            "module.list" => Ok(serde_json::to_value(self.list().await)?),
            "module.interface" => Ok(module::interface()),
            module::ACT => {
                let Act { id, act } = params(p)?;
                self.link(&id)?.call::<bool>(module::ACT, act).await?;
                Ok(serde_json::Value::Null)
            }
            module::CALL => {
                #[derive(Deserialize)]
                struct Call {
                    id: String,
                    #[serde(flatten)]
                    call: module::Call,
                }
                let Call { id, call } = params(p)?;
                self.link(&id)?.call(module::CALL, call).await
            }
            module::REACHABLE => {
                let module::Reachable { id, at } = params(p)?;
                let at = at.iter().map(|to| link::address(&id, to));
                let at = at.collect::<fileshare_core::Result<_>>()?;
                self.shared.reachable(&id, at);
                Ok(true.into())
            }
            module::SIGN => {
                let module::Sign { id, data } = params(p)?;
                let sig = self.identity.sign(&module::signed(&id, &data));
                Ok(serde_json::to_value(sig.to_vec())?)
            }
            module::LINK => {
                let module::Incoming { id, from, relayed } = params(p)?;
                let node = self.shared.node.get().cloned();
                let node = node.ok_or_else(|| IpcError::Protocol("still starting".into()))?;
                let (door, arrival) = doors::expect();
                tokio::spawn(async move {
                    let link = match arrival.come().await {
                        Ok(stream) => link::link(&id, &from, relayed, stream),
                        Err(e) => return tracing::debug!(id, "no connection from {from}: {e}"),
                    };
                    if let Err(e) = node.accept_link(link).await {
                        tracing::info!(id, "FileShare session with {from} ended: {e}");
                    }
                });
                Ok(serde_json::to_value(door)?)
            }
            "module.can_add" => Ok((!cfg!(feature = "app-store")).into()),
            #[cfg(not(feature = "app-store"))]
            "module.fetch" => {
                #[derive(Deserialize)]
                struct Fetch {
                    from: String,
                }
                let offer = self.fetch(params::<Fetch>(p)?.from).await?;
                Ok(serde_json::to_value(offer)?)
            }
            #[cfg(not(feature = "app-store"))]
            "module.install" => {
                #[derive(Deserialize)]
                struct Install {
                    token: u64,
                }
                self.install(params::<Install>(p)?.token).await?;
                Ok(serde_json::Value::Null)
            }
            #[cfg(not(feature = "app-store"))]
            "module.remove" => {
                #[derive(Deserialize)]
                struct Remove {
                    id: String,
                }
                self.remove_module(params::<Remove>(p)?.id).await?;
                Ok(serde_json::Value::Null)
            }
            other => Err(IpcError::Rpc {
                code: codes::METHOD_NOT_FOUND,
                message: format!("unknown method {other:?}"),
            }),
        }
    }
}
