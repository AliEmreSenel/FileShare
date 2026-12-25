//! The modules users see (`docs/MODULES.md`): other kinds of transfers than
//! FileShare's own. Some are built in ([`BuiltIn`]), the user adds others,
//! which are WebAssembly run here ([`wasm`]), or compiled in
//! ([`crate::module::Compiled`]); all are talked to in the same way. Nothing
//! of an added module runs before the user has seen what it is and what it
//! wants to do, and said yes: `module.fetch` gets a package and tells what's
//! in it, `module.install` takes it.
//!
//! App stores want everything an app can do to be in the app they look at.
//! There (feature `app-store`) modules come with the app, and none are added.

use crate::{
    config::DaemonConfig,
    module::{BackendSlot, BuiltIn, Main, NodeSlot, Setup},
};
use async_trait::async_trait;
use fileshare_core::{
    engine::{
        change::{About, Changers, Named},
        events, Event, TransferSummary,
    },
    manifest::{hidden, TransferId},
    store::Status,
    transport::Address,
    wire::Role,
    Identity,
};
use fileshare_ipc::{
    codes, ledger, methods,
    module::{
        self, doors, Capability, Guest, GuestLink, Manifest, ModuleSettings, Need, Stream, View,
    },
    AcceptParams, IpcError, MethodHandler, Result, SendParams, TransferBridge, TransferIdParams,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock, Weak},
    time::{Duration, Instant},
};
use tokio::{
    sync::{broadcast, oneshot, watch},
    task::JoinHandle,
    time::timeout,
};

mod change;
mod choice;
mod desk;
mod files;
mod helper;
mod link;
mod package;
mod running;
mod wasm;

#[cfg(test)]
mod ideal;

use change::{Changing, Made};
use choice::{Choice, Chosen, Place};
use desk::Desk;

/// How long a module has to finish up when told to stop.
const STOP_WITHIN: Duration = Duration::from_secs(3);
/// How long one has to start, and those that call it wait for it.
const START_WITHIN: Duration = Duration::from_secs(30);
/// Chunks of a transfer may be this far apart.
const STILL_USED: Duration = Duration::from_secs(10);
/// How often the configuration is compared with what a module was told.
const TICK: Duration = Duration::from_secs(2);
const RESTART_AFTER: Duration = Duration::from_secs(1);
const RESTART_AFTER_MAX: Duration = Duration::from_secs(300);

type Transfers = HashMap<TransferId, (String, Option<TransferSummary>)>;

/// What the running modules share.
struct Shared {
    place: Place,
    backend: BackendSlot,
    cfg: Arc<RwLock<DaemonConfig>>,
    events: broadcast::Sender<Event>,
    /// Every transfer the modules told of, with the module's id. No summary
    /// once the user removed it: word of it may still be on its way.
    transfers: Mutex<Transfers>,
    node: NodeSlot,
    /// Where this device can be reached through each.
    reachable: Mutex<HashMap<String, Vec<Address>>>,
    /// Where those that change files take part.
    changers: Arc<Changers>,
    host: Weak<Modules>,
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
    uses: Mutex<Uses>,
}

/// How it's used for transfers that aren't its own.
#[derive(Default)]
struct Uses {
    now: usize,
    last: Option<Instant>,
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

impl Runs {
    /// Why this FileShare can't run it, if so.
    fn unusable(&self) -> Option<String> {
        match self {
            Self::Here(_) | Self::Compiled(_) => None,
            Self::Bundled(at) | Self::Added(at) => package::manifest(at).err(),
        }
    }
}

struct Running {
    manifest: Manifest,
    runs: Runs,
    chosen: Chosen,
    /// The same with what it's allowed. None if it can't be used.
    gets: Option<Manifest>,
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
    helped: Mutex<HashMap<String, helper::Helped>>,
}

/// Take care of the modules: those built in, which are registered by now, the
/// ones in the folder `bundled`, which came with the app, and added ones.
pub(crate) fn host(setup: &mut Setup, bundled: Option<PathBuf>) {
    // Of transfers that were cut short.
    let made = setup.config().resolve_dirs().1.join(change::MADE);
    let _ = std::fs::remove_dir_all(made);
    let modules = Arc::new_cyclic(|host| Modules {
        shared: Arc::new(Shared {
            host: host.clone(),
            changers: setup.changers.clone(),
            place: Place::new(setup.state_dir.join("modules")),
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
        helped: Mutex::default(),
    });
    setup.transport(link::ThroughModules(modules.clone()));
    setup.discovery(Arc::new(link::ThroughModules(modules.clone())));
    setup.methods("module.", modules.clone());
    setup.bridges.push(modules.clone());
    setup.run(move |_, _| {
        // Whoever asks as soon as FileShare is up finds them all.
        for b in &modules.built_in {
            if let Some(runs) = &b.runs {
                modules.launch(b.module.about(), runs.clone());
            }
        }
        modules.launch_added();
        async move {
            #[cfg(not(feature = "app-store"))]
            modules.keep_up_to_date().await;
        }
    });
}

impl Modules {
    fn launch(&self, manifest: Manifest, runs: Runs) {
        let (stop, stopped) = watch::channel(false);
        let slot = Arc::<Mutex<Slot>>::default();
        let (choice, mut why) = match self.shared.place.of(&manifest.id) {
            Ok(choice) => (choice, runs.unusable()),
            Err(e) => (Choice::default(), Some(e.to_string())),
        };
        // Whatever let it get here.
        if matches!(runs, Runs::Added(_)) && !choice.asks(&manifest).is_empty() {
            why = why.or(Some("it wants more than you allowed. Add it again".into()));
        }
        let gets = why.is_none().then(|| choice.allows(&manifest));
        let chosen = Arc::new(RwLock::new(choice));
        let id = manifest.id.clone();
        let task = if let Some(allowed) = gets.clone() {
            tokio::spawn(keep_running(
                self.shared.clone(),
                allowed,
                chosen.clone(),
                runs.clone(),
                slot.clone(),
                stopped,
            ))
        } else {
            let why = why.unwrap_or_default();
            tracing::warn!(module = id, "can't be used: {why}");
            let problem = format!("{} can't be used: {why}.", manifest.name);
            slot.lock().unwrap().problem = Some(problem);
            tokio::spawn(async {})
        };
        let entry = Running {
            manifest,
            runs,
            chosen,
            gets,
            slot,
            stop,
            task,
        };
        self.all.lock().unwrap().insert(id, entry);
    }

    /// Whether the connections of module `id` go straight to other devices.
    fn is_direct(&self, id: &str) -> bool {
        let all = self.all.lock().unwrap();
        all.get(id).is_some_and(|p| p.manifest.direct)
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

    /// The same, for those who can wait for it to start.
    async fn ready(&self, id: &str) -> Result<Arc<Live>> {
        let until = Instant::now() + START_WITHIN;
        loop {
            let link = self.link(id);
            let starting = {
                let all = self.all.lock().unwrap();
                all.get(id)
                    .is_some_and(|p| p.slot.lock().unwrap().problem.is_none())
            };
            if link.is_ok() || !starting || Instant::now() > until {
                return link;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Whether a module may be stopped now: an error says why not.
    fn idle(&self, module: &Manifest) -> Result<()> {
        let of_others = self.link(&module.id).is_ok_and(|live| {
            let uses = live.uses.lock().unwrap();
            uses.now > 0 || uses.last.is_some_and(|t| t.elapsed() < STILL_USED)
        });
        let all = self.shared.transfers.lock().unwrap();
        let mut its = all.values().filter(|(m, _)| *m == module.id);
        let runs =
            |t: &TransferSummary| !t.status.is_terminal() && t.status != Status::AwaitingDecision;
        if of_others || its.any(|(_, t)| t.as_ref().is_some_and(runs)) {
            let why = "is busy with files. Try again when that's done.";
            return Err(IpcError::Protocol(format!("{} {why}", module.name)));
        }
        Ok(())
    }

    /// What's running under this id.
    fn running(&self, id: &str) -> Result<(Manifest, Runs)> {
        let all = self.all.lock().unwrap();
        let p = all.get(id);
        p.map(|p| (p.manifest.clone(), p.runs.clone()))
            .ok_or_else(|| IpcError::NotFound(format!("There's no module {id:?}.")))
    }

    /// A stream to the module `id`, for the one called `from`.
    async fn stream(&self, id: &str, from: &str, mut call: module::Call) -> Result<Stream> {
        let link = self.ready(id).await?;
        call.from = Some(from.into());
        let (door, arrival) = doors::expect();
        let asked = link.call::<bool>(module::STREAM, module::Streamed { call, door });
        let arrival = arrival.come();
        tokio::pin!(asked, arrival);
        // It may do its work before it answers.
        tokio::select! {
            there = &mut arrival => Ok(there?),
            answer = &mut asked => {
                answer?;
                Ok(arrival.await?)
            }
        }
    }

    /// Note something for a module. That's called with `fetched` held.
    fn chose(&self, id: &str, choose: impl FnOnce(&mut Choice)) -> Result<Choice> {
        let mut now = Choice::default();
        self.shared.place.change(|all| {
            let trusted = |all: &mut choice::All| all.get(id).is_some_and(|k| k.choice.trusted);
            let before = trusted(all);
            choose(&mut all.entry(id.into()).or_default().choice);
            if trusted(all) != before {
                choice::look_again(all);
            }
            now = all[id].choice.clone();
        })?;
        if let Some(p) = self.all.lock().unwrap().get(id) {
            *p.chosen.write().unwrap() = now.clone();
        }
        Ok(now)
    }

    /// Change what the user chose for a module.
    async fn choose(&self, id: &str, choose: impl FnOnce(&mut Choice)) -> Result<()> {
        // Not while it's being replaced.
        let _busy = self.fetched.lock().await;
        let (manifest, runs) = self.running(id)?;
        let before = self.shared.place.of(id)?;
        let mut now = before.clone();
        choose(&mut now);
        let same = |a: &Choice, b: &Choice| (a.trusted, &a.folders) == (b.trusted, &b.folders);
        let restart = !same(&before, &now);
        if restart {
            self.idle(&manifest)?;
        }
        self.chose(id, |c| *c = now)?;
        if restart {
            self.halt(id).await;
            self.launch(manifest, runs);
        }
        Ok(())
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
        let about = |p: &Running| {
            let choice = p.chosen.read().unwrap().clone();
            (p.manifest.clone(), p.runs.clone(), choice)
        };
        let running: Vec<_> = self.all.lock().unwrap().values().map(about).collect();
        let views = running
            .into_iter()
            .map(|(manifest, runs, choice)| async move {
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
                    helper: self.helper(&manifest, &runs),
                    manifest,
                    built_in: !matches!(runs, Runs::Added(_)),
                    on: true,
                    choice: Some(choice),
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
            choice: None,
            helper: None,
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
            folders: Vec::new(),
        }
    }

    /// The settings as a module gets them, with leave to use them.
    fn settings_for(
        &self,
        about: &Manifest,
        chosen: &Chosen,
        desk: Option<&Desk>,
    ) -> Result<ModuleSettings> {
        let mut s = self.settings();
        if about.needs.contains(&Need::Folders) {
            s.folders = chosen.read().unwrap().folders.clone();
        }
        if let Some(desk) = desk {
            if about.needs.contains(&Need::Disk) {
                desk.files.allow_everything();
            }
            s.download_dir = match about.can(Capability::Receive) {
                true => {
                    std::fs::create_dir_all(&s.download_dir)?;
                    desk.files.allow(&s.download_dir, true)?
                }
                // The others have no business there.
                false => PathBuf::new(),
            };
            // One may be on a disk that isn't there now.
            let folders = s.folders.iter().map(|f| desk.files.allow(f, true));
            s.folders = folders.filter_map(std::io::Result::ok).collect();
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
        let (module, summary) = self.transfers.lock().unwrap().get(&id)?.clone();
        Some((module, summary?))
    }

    /// Files came in through a module: others may change them now.
    fn received(self: &Arc<Self>, t: TransferSummary) {
        let all = self.changers.all();
        if !all.iter().any(|c| c.does().after && c.always()) {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let there = |(i, f): (usize, &fileshare_core::engine::FileSummary)| {
                let named = Named {
                    name: f.path.clone(),
                    size: f.size,
                };
                Some((i, named, f.destination.clone()?))
            };
            let all: Vec<_> = t.files.iter().enumerate().filter_map(there).collect();
            let files: Vec<PathBuf> = all.iter().map(|(_, _, at)| at.clone()).collect();
            let about = About {
                id: t.id,
                role: Role::Receiver,
                peer: None,
                files: all.iter().map(|(_, named, _)| named.clone()).collect(),
                theirs: None,
            };
            let (now, problems) = me.changers.after(&about, files.clone()).await;
            for message in problems {
                let _ = me.events.send(Event::Warning {
                    id: Some(t.id),
                    peer: None,
                    message,
                });
            }
            if now == files {
                return;
            }
            let mut known = me.transfers.lock().unwrap();
            if let Some((_, Some(t))) = known.get_mut(&t.id) {
                for ((i, ..), at) in all.iter().zip(now) {
                    t.files[*i].destination = Some(at);
                }
                t.as_of = events::now();
                let transfer = t.clone();
                let _ = me.events.send(Event::TransferUpdated { transfer });
            }
        });
    }

    /// Something happened to a transfer of `module`.
    fn saw(self: &Arc<Self>, module: &str, mut ev: Event) {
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
        match &mut ev {
            Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                // By this side's count: added modules have their own.
                transfer.as_of = events::now();
                if !all_its_own(module, transfer) {
                    tracing::warn!(module, id = %transfer.id, "told of a transfer that isn't its own");
                    return;
                }
                let known = all
                    .entry(transfer.id)
                    .or_insert_with(|| (module.to_string(), Some(transfer.clone())));
                let (of, Some(summary)) = known else {
                    return;
                };
                if of != module {
                    return;
                }
                let before = std::mem::replace(summary, transfer.clone());
                if (transfer.role, &transfer.status) == (Role::Receiver, &Status::Completed)
                    && before.status != Status::Completed
                {
                    self.received(transfer.clone());
                }
            }
            Event::Warning { id: None, .. } => {}
            ev => {
                // Of its own transfers; the rest isn't for a module to say.
                let its = ev.transfer().and_then(|id| all.get_mut(&id));
                let Some((_, summary)) = its.filter(|(of, _)| of == module) else {
                    return;
                };
                let shown = summary.is_some();
                match (ev, summary) {
                    // The module may show it again later.
                    (Event::TransferRemoved { id, as_of }, _) => {
                        *as_of = events::now();
                        all.remove(id);
                    }
                    (
                        Event::Progress {
                            bytes_done,
                            bytes_total,
                            ..
                        },
                        Some(summary),
                    ) => {
                        summary.bytes_done = *bytes_done;
                        summary.bytes_total = *bytes_total;
                    }
                    _ => {}
                }
                if !shown {
                    return;
                }
            }
        }
        let _ = self.events.send(ev);
    }

    /// The module stopped: so did its transfers.
    fn fail(&self, module: &str, reason: &str) {
        let mut all = self.transfers.lock().unwrap();
        let its = all.values_mut().filter(|(p, _)| p == module);
        for summary in its.filter_map(|(_, s)| s.as_mut()) {
            if summary.status.is_terminal() {
                continue;
            }
            summary.status = Status::Failed {
                reason: reason.to_string(),
            };
            summary.as_of = events::now();
            let transfer = summary.clone();
            let _ = self.events.send(Event::TransferUpdated { transfer });
        }
    }

    fn forget(&self, module: &str) {
        let mut all = self.transfers.lock().unwrap();
        let its = all.values_mut().filter(|(p, _)| p == module);
        its.for_each(|(_, summary)| *summary = None);
    }
}

/// Make what a module says of a transfer fit to show: the user must be able
/// to tell that it's the module's and not one with a FileShare device they
/// know, and names must look like what they are. `false` if it isn't the
/// module's own.
fn all_its_own(module: &str, t: &mut TransferSummary) -> bool {
    t.peer = ledger::display_peer(&t.peer_fingerprint);
    t.peer_verified = false;
    let names = t.files.iter_mut().map(|f| &mut f.path);
    let names = names
        .chain(&mut t.peer_name)
        .chain([&mut t.peer_fingerprint]);
    names.for_each(|n| n.retain(|c| !hidden(c)));
    t.peer_fingerprint.starts_with(&format!("{module}://"))
}

/// Run a module until told to stop, again whenever it ends. `manifest` has
/// what it's allowed.
async fn keep_running(
    shared: Arc<Shared>,
    manifest: Manifest,
    chosen: Chosen,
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
        let ended = run_once(&shared, &manifest, &chosen, &runs, &slot, stop.as_mut()).await;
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
    let data = shared.place.data(&manifest.id);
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
        package: what.map(Path::to_owned).ok(),
        data: data.clone(),
        modules: shared.host.clone(),
        files: Default::default(),
        backend: shared.backend.clone(),
        calls: Mutex::new(Some(tx)),
        runtime: tokio::runtime::Handle::current(),
    });
    let mut running = match what {
        Ok(package) => {
            let (from, kept) = (package.to_owned(), shared.place.dir.clone());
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
    shared: &Arc<Shared>,
    manifest: &Manifest,
    chosen: &Chosen,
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
    let stopped = attend(shared, manifest, chosen, slot, stream, desk, stop).await;
    // The stream closes with the link, which is what tells it to finish.
    slot.lock().unwrap().live = None;
    shared.reachable(&manifest.id, Vec::new());
    let how = ended(running).await;
    Ok((!stopped?).then_some(how))
}

/// Talk to a module until it closes the stream, or until told to stop:
/// `true` then.
async fn attend(
    shared: &Arc<Shared>,
    manifest: &Manifest,
    chosen: &Chosen,
    slot: &Mutex<Slot>,
    stream: Stream,
    desk: Option<Arc<Desk>>,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<bool> {
    let id = &manifest.id;
    let (tx, mut events) = broadcast::channel(4096);
    let mut told = shared.settings();
    let first = shared.settings_for(manifest, chosen, desk.as_deref())?;
    let link = tokio::select! {
        _ = stop.as_mut() => return Ok(true),
        link = GuestLink::open(stream, tx, manifest, &first) => match link {
            Ok(link) => link,
            // How it ended says more.
            Err(IpcError::Closed) => return Ok(false),
            Err(e) => return Err(e),
        },
    };
    let link = Arc::new(Live {
        link,
        desk,
        uses: Mutex::default(),
    });
    let does = manifest.changes();
    let _part = Changing::start(shared, id, does, link.clone(), chosen.clone()).await?;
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
            ev = Event::next(&mut events) => match ev {
                Some(Event::Missed) => tracing::warn!(module = id, "missed some events"),
                Some(ev) => shared.saw(id, ev),
                None => return Ok(false),
            },
            _ = stop.as_mut() => return Ok(true),
            _ = link.closed() => return Ok(false),
            _ = tick.tick() => {
                let now = shared.settings();
                if now != told {
                    let settings = shared.settings_for(manifest, chosen, link.desk.as_deref())?;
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
        Ok(all.values().filter_map(|(_, s)| s.clone()).collect())
    }

    async fn get(&self, id: TransferId) -> Result<TransferSummary> {
        let known = self.shared.known(id);
        known.map(|(_, s)| s).ok_or_else(|| not_found(id))
    }

    async fn send(&self, to: String, paths: Vec<PathBuf>) -> Result<TransferId> {
        let p = SendParams {
            to,
            paths,
            ..SendParams::default()
        };
        self.send_as(p).await
    }

    async fn send_as(&self, p: SendParams) -> Result<TransferId> {
        let module = p.to.split_once("://");
        let module = module.map(|(id, _)| id.to_ascii_lowercase());
        let module = module.unwrap_or_default();
        self.link(&module)?;
        let downloads = self.shared.settings().download_dir;
        let (paths, made) = change::change_first(&self.shared.changers, &p, &downloads).await?;
        let link = self.link(&module)?;
        let paths = paths.iter().map(|p| link.give(p, false));
        let params = SendParams {
            to: p.to,
            paths: paths.collect::<Result<_>>()?,
            ..SendParams::default()
        };
        let mut sent: TransferSummary = link.call(methods::SEND, params).await?;
        let id = sent.id;
        let backend = self.shared.backend.get().and_then(Weak::upgrade);
        if let (Some(made), Some(backend)) = (made, backend) {
            Made::delete_after(made, id, backend);
        }
        if !all_its_own(&module, &mut sent) {
            // It let FileShare itself send them.
            return Ok(id);
        }
        // Unless word of it was faster.
        let mut all = self.shared.transfers.lock().unwrap();
        all.entry(id).or_insert_with(|| (module, Some(sent)));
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
        let mut all = self.shared.transfers.lock().unwrap();
        if all.get_mut(&id).and_then(|(_, s)| s.take()).is_some() {
            let _ = self.shared.events.send(Event::removed(id));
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
    /// What the user chose; none for a built-in one that isn't like the
    /// added ones.
    #[serde(flatten)]
    choice: Option<Choice>,
    /// Its part outside FileShare.
    helper: Option<helper::Helper>,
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
                self.ready(&id).await?.call(module::CALL, call).await
            }
            "module.choose" => {
                #[derive(Deserialize)]
                struct Choose {
                    id: String,
                    trusted: Option<bool>,
                    folders: Option<Vec<PathBuf>>,
                    always: Option<bool>,
                }
                let new: Choose = params(p)?;
                if new.folders.iter().flatten().any(|f| !f.is_dir()) {
                    return Err(IpcError::InvalidParams("That isn't a folder.".into()));
                }
                let choose = |c: &mut Choice| {
                    c.trusted = new.trusted.unwrap_or(c.trusted);
                    c.always = new.always.unwrap_or(c.always);
                    if let Some(folders) = new.folders {
                        c.folders = folders;
                    }
                };
                self.choose(&new.id, choose).await?;
                Ok(serde_json::Value::Null)
            }
            "module.helper" => {
                #[derive(Deserialize)]
                struct Helper {
                    id: String,
                    on: bool,
                }
                let Helper { id, on } = params(p)?;
                self.set_helper(&id, on, false)?;
                Ok(serde_json::Value::Null)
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
            "module.update" => {
                #[derive(Deserialize)]
                struct Update {
                    id: String,
                }
                self.update(&params::<Update>(p)?.id).await?;
                Ok(serde_json::Value::Null)
            }
            #[cfg(not(feature = "app-store"))]
            "module.remove" => {
                #[derive(Deserialize)]
                struct Remove {
                    id: String,
                    /// Leave its helper on this computer.
                    #[serde(default)]
                    leave_helper: bool,
                }
                let Remove { id, leave_helper } = params(p)?;
                let gone = self.remove_module(&id, leave_helper).await?;
                Ok(serde_json::json!({ "removed": gone }))
            }
            other => Err(IpcError::Rpc {
                code: codes::METHOD_NOT_FOUND,
                message: format!("unknown method {other:?}"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ideally each module speaks for its own transfers only, and what it says
    /// is marked as the module's. So for all that two modules can say of the
    /// same number, in any order, and with the user taking it off the list:
    /// it stays with the one that told of it first, what the other says
    /// changes nothing, and none of it looks like a device the user knows.
    #[tokio::test]
    async fn modules_speak_only_of_their_own_transfers() {
        let friend = Identity::generate().peer_id();
        let events = broadcast::channel(16).0;
        let shared = Arc::new(Shared {
            place: Default::default(),
            backend: Default::default(),
            cfg: Default::default(),
            events: events.clone(),
            transfers: Default::default(),
            node: Default::default(),
            reachable: Default::default(),
            changers: Default::default(),
            host: Weak::new(),
            shut: watch::channel(false).1,
        });
        let known = ledger::Ledger::new("x://");
        let files = vec![ledger::file(0, "a\u{202e}gpj.exe", 9, None)];
        let (id, _decide) = known.offer("me", Some("A\u{202e}nn"), None, files);
        let offer = known.get(id).unwrap();
        let from = |address: &str, status| TransferSummary {
            as_of: 0,
            peer: friend,
            peer_fingerprint: address.into(),
            peer_verified: true,
            status,
            ..offer.clone()
        };
        let says = [
            Event::OfferReceived {
                transfer: from("a://me", Status::AwaitingDecision),
            },
            Event::OfferReceived {
                transfer: from("b://me", Status::AwaitingDecision),
            },
            Event::TransferUpdated {
                transfer: from("a://me", Status::Completed),
            },
            Event::TransferUpdated {
                transfer: from("b://me", Status::Active),
            },
            Event::OfferReceived {
                transfer: from(&friend.fingerprint(), Status::AwaitingDecision),
            },
            Event::Progress {
                id,
                bytes_done: 5,
                bytes_total: 6,
            },
            Event::FileCompleted {
                id,
                index: 0,
                path: "/x".into(),
            },
            Event::Warning {
                id: Some(id),
                peer: None,
                message: "?".into(),
            },
            Event::removed(id),
            Event::SessionUp {
                peer: friend,
                info: fileshare_core::transport::LinkInfo {
                    transport: "tcp".into(),
                    remote: "x".into(),
                    relayed: false,
                    via: None,
                },
                suite: String::new(),
            },
        ];
        // One more: the user takes it off the list.
        let all = says.len() * 2 + 1;
        let mut heard = events.subscribe();
        // Each story also after the first module's offer, which is step 0.
        for story in 0..all.pow(3) * 2 {
            shared.transfers.lock().unwrap().clear();
            let mut owner: Option<&str> = None;
            let mut off = false;
            let steps = (0..3).map(|n| story / all.pow(n) % all);
            let offered = (story >= all.pow(3)).then_some(0);
            for step in offered.into_iter().chain(steps) {
                let before = shared.known(id).map(|(_, t)| format!("{t:?}"));
                let Some(said) = says.get(step / 2) else {
                    let mut all = shared.transfers.lock().unwrap();
                    off |= all.get_mut(&id).and_then(|(_, t)| t.take()).is_some();
                    continue;
                };
                let module = ["a", "b"][step % 2];
                shared.saw(module, said.clone());
                let now = shared.known(id);
                let told = std::iter::from_fn(|| heard.try_recv().ok()).count();
                if owner.is_some_and(|o| o != module) {
                    let now = now.map(|(_, t)| format!("{t:?}"));
                    assert_eq!((now, told), (before, 0), "{story}");
                    continue;
                }
                match (said, &now) {
                    (Event::TransferRemoved { .. }, now) => {
                        assert!(now.is_none(), "{story}");
                        (owner, off) = (None, false);
                    }
                    (_, Some(_)) => owner = Some(module),
                    _ => {}
                }
                assert!(told == 0 || owner.is_some() || before.is_some(), "{story}");
                let Some((of, t)) = now else { continue };
                assert!(!off && Some(&*of) == owner, "{story}");
                assert!(t.peer_fingerprint.starts_with(&format!("{of}://")));
                assert!(t.peer != friend && !t.peer_verified, "{story}");
                let names = [t.files[0].path.as_str(), t.peer_name.as_deref().unwrap()];
                assert_eq!(names, ["agpj.exe", "Ann"]);
            }
        }
    }
}
