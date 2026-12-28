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
    people::{Networks, People},
};
use async_trait::async_trait;
use fileshare_core::{
    engine::{
        change::{About, Changers, Named, MADE},
        events, Event, Status, TransferSummary,
    },
    manifest::{hidden, shown_text, TransferId},
    transport::Address,
    wire::Role,
    Identity, Purpose,
};
use fileshare_ipc::{
    codes, ledger, methods,
    module::{
        self, doors, Capability, Guest, GuestLink, Manifest, ModuleSettings, Need, Person, Stream,
        View,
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

use change::{Changing, Made};
use choice::{Choice, Chosen, Place};
use desk::Desk;
use files::Leave;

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

/// A module's own transfer.
struct Its {
    module: String,
    /// None once the user removed it: word of it may still be on its way.
    summary: Option<TransferSummary>,
    /// What of the user's it has for it.
    leave: Vec<Leave>,
    /// What the user sent, to send it once more.
    sent: Option<SendParams>,
}

/// So many are remembered of each module.
const MOST_TRANSFERS: usize = 10_000;
/// A module may say something about itself this often in ten seconds, and so
/// much at once.
const MOST_SAID: u32 = 5;
const LONGEST: usize = 500;
/// How often to see whether a module still answers, and how often it may miss
/// that.
const ASK_EVERY: Duration = Duration::from_secs(30);
const MISSES: u32 = 2;

/// What the running modules share.
struct Shared {
    place: Place,
    backend: BackendSlot,
    cfg: Arc<RwLock<DaemonConfig>>,
    events: broadcast::Sender<Event>,
    /// Every transfer the modules told of.
    transfers: Mutex<HashMap<TransferId, Its>>,
    node: NodeSlot,
    /// Where this device can be reached through each.
    reachable: Mutex<HashMap<String, Vec<Address>>>,
    /// Where those that change files take part.
    changers: Arc<Changers>,
    host: Weak<Modules>,
    people: Arc<People>,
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
    /// What it said about itself: since when, and how often.
    said: Mutex<Option<(Instant, u32)>>,
    /// What it showed last, and when.
    showed: Mutex<Option<(Instant, View)>>,
}

/// How it's used for transfers that aren't its own.
#[derive(Default)]
struct Uses {
    now: usize,
    last: Option<Instant>,
}

impl Live {
    /// Let it use something of the user's, for as long as the second is there.
    /// The first is where that is, as it sees it.
    fn give(&self, path: &Path, write: bool) -> Result<(PathBuf, Option<Leave>)> {
        Ok(match &self.desk {
            Some(desk) => {
                let (at, leave) = desk.files.allow(path, write)?;
                (at, Some(leave))
            }
            None => (std::path::absolute(path)?, None),
        })
    }

    /// The same for all of these. They may be very many, and each is looked at
    /// on the disk.
    async fn give_all(
        self: &Arc<Self>,
        paths: Vec<PathBuf>,
        write: bool,
    ) -> Result<(Vec<PathBuf>, Vec<Leave>)> {
        let me = self.clone();
        let all = move || {
            let given = paths.iter().map(|p| me.give(p, write));
            let given = given.collect::<Result<Vec<_>>>()?;
            let (at, leave): (_, Vec<_>) = given.into_iter().unzip();
            Ok((at, leave.into_iter().flatten().collect()))
        };
        tokio::task::spawn_blocking(all)
            .await
            .map_err(std::io::Error::other)?
    }

    /// What it shows now.
    async fn view(&self, id: &str, within: Duration) -> Result<View> {
        let view = timeout(within, self.call::<View>(module::VIEW, ()));
        let mut view = view.await.unwrap_or(Err(IpcError::Timeout))?;
        // Whom others reach isn't for it to say.
        let its = format!("{id}://");
        view.people.retain(|p| p.to.starts_with(&its));
        *self.showed.lock().unwrap() = Some((Instant::now(), view.clone()));
        Ok(view)
    }

    /// Whom it reaches, for those who can't wait long and ask often: as it said
    /// a moment ago, or before it stopped answering.
    async fn people(&self, id: &str) -> Vec<Person> {
        let showed = self.showed.lock().unwrap().clone();
        let new = |(at, _): &(Instant, View)| at.elapsed() < Duration::from_secs(5);
        if !showed.as_ref().is_some_and(new) {
            match self.view(id, Duration::from_secs(1)).await {
                Ok(view) => return view.people,
                Err(IpcError::Timeout) => {
                    let view = showed.clone().map(|(_, view)| view).unwrap_or_default();
                    *self.showed.lock().unwrap() = Some((Instant::now(), view));
                }
                Err(_) => return Vec::new(),
            }
        }
        showed.map(|(_, view)| view.people).unwrap_or_default()
    }

    /// Returns once it doesn't answer any more. One that works on files may
    /// take its time.
    async fn hangs(&self) {
        let mut missed = 0;
        while missed < MISSES {
            tokio::time::sleep(ASK_EVERY).await;
            if self.is_busy() {
                continue;
            }
            match self.call::<View>(module::VIEW, ()).await {
                Err(IpcError::Timeout) if !self.is_busy() => missed += 1,
                _ => missed = 0,
            }
        }
    }

    /// Whether it works on files, and may do nothing else meanwhile.
    fn is_busy(&self) -> bool {
        self.uses.lock().unwrap().now > 0
    }

    /// Whether it can say one more thing about itself now.
    fn may_say(&self) -> bool {
        let mut said = self.said.lock().unwrap();
        let (since, times) = (*said)
            .filter(|(since, _)| since.elapsed() < Duration::from_secs(10))
            .unwrap_or((Instant::now(), 0));
        *said = Some((since, times + 1));
        times < MOST_SAID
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
pub(crate) fn host(setup: &mut Setup, bundled: Option<PathBuf>, people: Arc<People>) {
    // Of transfers that were cut short.
    let made = setup.config().resolve_dirs().1.join(MADE);
    let _ = std::fs::remove_dir_all(made);
    let modules = Arc::new_cyclic(|host| Modules {
        shared: Arc::new(Shared {
            host: host.clone(),
            changers: setup.changers.clone(),
            place: Place::new(setup.config().resolve_dirs().0.join("modules")),
            backend: setup.backend.clone(),
            cfg: setup.config.clone(),
            events: broadcast::channel(4096).0,
            transfers: Mutex::default(),
            node: setup.node.clone(),
            reachable: Mutex::default(),
            people,
            shut: setup.shut.clone(),
        }),
        identity: setup.identity.clone(),
        built_in: std::mem::take(&mut setup.modules),
        bundled,
        all: Mutex::default(),
        fetched: Default::default(),
        helped: Mutex::default(),
    });
    let it: Arc<dyn Networks> = modules.clone();
    modules.shared.people.ask(Arc::downgrade(&it));
    modules.expect_all();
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

#[async_trait]
impl Networks for Modules {
    async fn contacts(&self, wait: bool) -> Vec<(Person, bool)> {
        let all: Vec<_> = {
            let all = self.all.lock().unwrap();
            let gets = |p: &Running| p.gets.as_ref().is_some_and(|g| g.can(Capability::Receive));
            all.iter().map(|(id, p)| (id.clone(), gets(p))).collect()
        };
        let ask = all.into_iter().map(|(id, gets)| async move {
            let live = match wait {
                true => timeout(Duration::from_secs(5), self.ready(&id)).await,
                false => Ok(self.link(&id)),
            };
            let people = match live {
                Ok(Ok(live)) => live.people(&id).await,
                _ => Vec::new(),
            };
            let contacts = people.into_iter().filter(|p| p.contact);
            // It could put what it likes there itself.
            contacts.map(move |p| (p, gets)).collect::<Vec<_>>()
        });
        futures::future::join_all(ask).await.concat()
    }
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
        self.expect(&manifest, gets.is_some().then_some(&choice));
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

    /// Whether a module gets files that arrive while it isn't running, or was
    /// removed or can't be used.
    fn expect(&self, manifest: &Manifest, choice: Option<&Choice>) {
        let does = manifest.changes();
        let gets = choice.is_some_and(|c| does.keep || does.after && c.always);
        self.shared.changers.expect(&manifest.id, gets);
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
        let mut its = all.values().filter(|its| its.module == module.id);
        let runs =
            |t: &TransferSummary| !t.status.is_final() && t.status != Status::AwaitingDecision;
        if of_others || its.any(|its| its.summary.as_ref().is_some_and(runs)) {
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

    /// Note something for a module.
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
            self.expect(&p.manifest, p.gets.is_some().then_some(&now));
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

    async fn view(&self, module: &str) -> Result<View> {
        let link = self.link(module)?;
        link.view(module, Duration::from_secs(5)).await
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
                let view = self.view(&manifest.id).await;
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
                    setting: None,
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
            on: b.module.setting().is_none_or(|key| cfg.is_on(key)),
            setting: b.module.setting(),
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
    ) -> Result<(ModuleSettings, Vec<Leave>)> {
        let mut s = self.settings();
        let mut leave = Vec::new();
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
                    let (at, may) = desk.files.allow(&s.download_dir, true)?;
                    leave.push(may);
                    at
                }
                // The others have no business there.
                false => PathBuf::new(),
            };
            // One may be on a disk that isn't there now.
            let folders = s.folders.iter().map(|f| desk.files.allow(f, true));
            let (at, may): (_, Vec<_>) = folders.filter_map(std::io::Result::ok).unzip();
            s.folders = at;
            leave.extend(may);
        }
        Ok((s, leave))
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
        node.keep_announcing();
    }

    fn known(&self, id: TransferId) -> Option<(String, TransferSummary)> {
        let all = self.transfers.lock().unwrap();
        let its = all.get(&id)?;
        Some((its.module.clone(), its.summary.clone()?))
    }

    /// Forget the oldest transfer of a module that has too many.
    fn make_room(&self, all: &mut HashMap<TransferId, Its>, module: &str) {
        let its = all.iter().filter(|(_, its)| its.module == module);
        if its.clone().count() < MOST_TRANSFERS {
            return;
        }
        let over = |its: &Its| {
            let t = its.summary.as_ref()?;
            Some((!t.status.is_final(), t.created_at))
        };
        let oldest = its.min_by_key(|(_, its)| over(its)).map(|(id, _)| *id);
        if let Some(id) = oldest {
            if all.remove(&id).is_some_and(|its| its.summary.is_some()) {
                let _ = self.events.send(Event::removed(id));
            }
        }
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
            if let Some(t) = known.get_mut(&t.id).and_then(|its| its.summary.as_mut()) {
                for ((i, ..), at) in all.iter().zip(now) {
                    t.files[*i].destination = Some(at);
                }
                t.as_of = events::now();
                let transfer = t.clone();
                let _ = me.events.send(Event::TransferUpdated { transfer });
            }
        });
    }

    /// Something happened to a transfer of the module `about`, it says. If it
    /// has a desk, it was added, and may be anyone's.
    fn saw(self: &Arc<Self>, about: &Manifest, desk: Option<&Desk>, mut ev: Event) {
        let module = about.id.as_str();
        // A file it received is where it may put one. Others open it there, and
        // may be let change it.
        let put = |at: &Path| {
            let may = desk.is_none_or(|d| d.files.real(at, true).is_ok());
            may.then(|| files::outside(at))
        };
        let mut all = self.transfers.lock().unwrap();
        match &mut ev {
            Event::OfferReceived { transfer } | Event::TransferUpdated { transfer } => {
                // By this side's count: added modules have their own.
                transfer.as_of = events::now();
                if !all_its_own(module, transfer) {
                    tracing::warn!(module, id = %transfer.id, "told of a transfer that isn't its own");
                    return;
                }
                let known = all.get(&transfer.id).and_then(|its| its.summary.as_ref());
                let file = |i: usize| known?.files.get(i)?.destination.as_ref();
                // Once it's done, it may be let in there no longer.
                let there = |at: &mut Option<PathBuf>, known: Option<&PathBuf>| {
                    let same = |at: &PathBuf| known.filter(|k| **k == files::outside(at)).cloned();
                    *at = at.take().and_then(|at| same(&at).or_else(|| put(&at)));
                };
                for (i, f) in transfer.files.iter_mut().enumerate() {
                    there(&mut f.destination, file(i));
                }
                there(
                    &mut transfer.dest_dir,
                    known.and_then(|t| t.dest_dir.as_ref()),
                );
                if !all.contains_key(&transfer.id) {
                    self.make_room(&mut all, module);
                }
                let its = all.entry(transfer.id).or_insert_with(|| Its {
                    module: module.into(),
                    summary: Some(transfer.clone()),
                    leave: Vec::new(),
                    sent: None,
                });
                let Some(summary) = its.summary.as_mut().filter(|_| its.module == module) else {
                    return;
                };
                let before = std::mem::replace(summary, transfer.clone());
                its.settle();
                if (transfer.role, &transfer.status) == (Role::Receiver, &Status::Completed)
                    && before.status != Status::Completed
                {
                    self.received(transfer.clone());
                }
            }
            Event::Warning {
                id: None,
                peer,
                message,
            } => {
                *peer = None;
                *message = format!("{}: {}", about.name, said(message));
            }
            ev => {
                // Of its own transfers; the rest isn't for a module to say.
                let its = ev.transfer().and_then(|id| all.get_mut(&id));
                let Some(its) = its.filter(|its| its.module == module) else {
                    return;
                };
                let shown = its.summary.is_some();
                match (ev, &mut its.summary) {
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
                    (Event::FileCompleted { path, .. }, _) => match put(path) {
                        Some(there) => *path = there,
                        None => return,
                    },
                    (Event::Warning { peer, message, .. }, _) => {
                        *peer = None;
                        *message = said(message);
                    }
                    _ => {}
                }
                if !shown {
                    return;
                }
            }
        }
        if let Event::OfferReceived { transfer } = &ev {
            if self.take_unasked(transfer) {
                return;
            }
        }
        let _ = self.events.send(ev);
    }

    /// Accept what one offers whose files are taken without asking, or ask the
    /// user, once that's known. `false` if there's nothing to find out.
    fn take_unasked(self: &Arc<Self>, t: &TransferSummary) -> bool {
        let host = self.host.upgrade();
        let Some(host) = host.filter(|_| t.status == Status::AwaitingDecision) else {
            return false;
        };
        let (me, id, address) = (self.clone(), t.id, t.peer_fingerprint.clone());
        tokio::spawn(async move {
            if me.people.blocks(&address) {
                match host.reject(id).await {
                    Ok(()) => return drop(host.remove(id).await),
                    Err(e) => tracing::warn!(address, "can't decline by itself: {e}"),
                }
            }
            if me.people.takes(&address).await {
                match host.accept(id, None).await {
                    Ok(()) => return,
                    Err(e) => tracing::warn!(address, "can't accept by itself: {e}"),
                }
            }
            let all = me.transfers.lock().unwrap();
            let its = all.get(&id).and_then(|its| its.summary.clone());
            if let Some(transfer) = its.filter(|t| t.status == Status::AwaitingDecision) {
                let _ = me.events.send(Event::OfferReceived { transfer });
            }
        });
        true
    }

    /// The module stopped: so did its transfers.
    fn fail(&self, module: &str, reason: &str) {
        let mut all = self.transfers.lock().unwrap();
        let its = all.values_mut().filter(|its| its.module == module);
        for its in its {
            // None of it is any use to the next one that runs.
            its.leave.clear();
            let Some(summary) = &mut its.summary else {
                continue;
            };
            if summary.status.is_final() {
                continue;
            }
            summary.status = ledger::broken(reason);
            summary.as_of = events::now();
            let transfer = summary.clone();
            let _ = self.events.send(Event::TransferUpdated { transfer });
        }
    }

    fn forget(&self, module: &str) {
        let mut all = self.transfers.lock().unwrap();
        for (id, its) in all.iter_mut().filter(|(_, its)| its.module == module) {
            if its.summary.take().is_some() {
                let _ = self.events.send(Event::removed(*id));
            }
        }
    }
}

impl Its {
    /// It needs nothing of the user's any more, once it's over.
    fn settle(&mut self) {
        if (self.summary.as_ref()).is_none_or(|t| t.status.is_final()) {
            self.leave.clear();
        }
    }
}

/// What a module says, fit to show.
fn said(text: &str) -> String {
    let mut text = shown_text(text);
    if let Some((end, _)) = text.char_indices().nth(LONGEST) {
        text.truncate(end);
        text.push('…');
    }
    text
}

/// Make what a module says of a transfer fit to show: the user must be able
/// to tell that it's the module's and not one with a FileShare device they
/// know, and names must look like what they are. `false` if it isn't the
/// module's own.
fn all_its_own(module: &str, t: &mut TransferSummary) -> bool {
    t.peer = ledger::display_peer(&t.peer_fingerprint);
    t.peer_verified = false;
    t.stranger = false;
    let names = t.files.iter_mut().map(|f| &mut f.path);
    let names = names.chain(&mut t.peer_name);
    names.for_each(|n| n.retain(|c| !hidden(c)));
    let why = match &mut t.status {
        Status::Rejected { reason } | Status::Cancelled { reason, .. } => Some(reason),
        _ => None,
    };
    let texts = why.into_iter().chain(&mut t.message);
    let texts = texts.chain(t.waits.iter_mut().map(|w| &mut w.text));
    texts.for_each(|text| *text = said(text));
    // Taking those characters out could make it somebody else's.
    let at = &t.peer_fingerprint;
    at.starts_with(&format!("{module}://")) && !at.contains(hidden)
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
        return stopped(running).await;
    }
    "it closed the connection".into()
}

/// Wait until one that was ended is gone, but not for one that's in the middle
/// of something with a disk that doesn't answer. It ends once that does.
async fn stopped(mut running: running::Running) -> String {
    let how = timeout(STOP_WITHIN, running.ended()).await;
    how.unwrap_or_else(|_| "it was stopped".into())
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
    stopped(running).await;
    started
}

/// `None` when told to stop, else how it ended.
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
    let (first, mut leave) = shared.settings_for(manifest, chosen, desk.as_deref())?;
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
        said: Mutex::default(),
        showed: Mutex::default(),
    });
    let does = manifest.changes();
    let _part = tokio::select! {
        _ = stop.as_mut() => return Ok(true),
        part = Changing::start(shared, id, does, link.clone(), chosen.clone()) => part?,
    };
    *slot.lock().unwrap() = Slot {
        live: Some(link.clone()),
        problem: None,
    };
    if manifest.can(Capability::Discover) {
        // It missed what was announced before.
        if let Some(node) = shared.node.get().cloned() {
            node.keep_announcing();
        }
    }
    // Asked next to listening to it, as it may not answer.
    let kept_up = async {
        let mut tick = tokio::time::interval(TICK);
        loop {
            tick.tick().await;
            let now = shared.settings();
            // One that works on files hears of it once it has time.
            if now == told || link.is_busy() {
                continue;
            }
            let settings = shared.settings_for(manifest, chosen, link.desk.as_deref());
            let Ok((settings, new)) = settings else {
                continue;
            };
            match link.call::<bool>(module::CONFIGURE, settings).await {
                Ok(_) => {
                    // It has no business with what it had before.
                    leave = new;
                    told = now;
                }
                // It may have begun with some just now. If not, see `hangs`.
                Err(IpcError::Timeout) => {}
                Err(e) => return Err(e),
            }
        }
    };
    let mut kept_up = std::pin::pin!(kept_up);
    let mut hangs = std::pin::pin!(link.hangs());
    loop {
        tokio::select! {
            // What it still said comes before its end.
            biased;
            ev = Event::next(&mut events) => match ev {
                Some(Event::Missed) => tracing::warn!(module = id, "missed some events"),
                Some(Event::Warning { id: None, .. }) if !link.may_say() => {}
                Some(ev) => shared.saw(manifest, link.desk.as_deref(), ev),
                None => return Ok(false),
            },
            _ = stop.as_mut() => return Ok(true),
            _ = link.closed() => return Ok(false),
            why = &mut kept_up => return why,
            () = &mut hangs => return Err(IpcError::Protocol("it didn't answer any more".into())),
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
        Ok(all.values().filter_map(|its| its.summary.clone()).collect())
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
        if p.message.is_some() {
            return Err(IpcError::InvalidParams(format!(
                "{module}:// takes no note"
            )));
        }
        let downloads = self.shared.settings().download_dir;
        let (paths, made) = change::change_first(&self.shared.changers, &p, &downloads).await?;
        let link = self.link(&module)?;
        let (paths, leave) = link.give_all(paths, false).await?;
        let params = SendParams {
            to: p.to.clone(),
            paths,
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
        if !all.contains_key(&id) {
            self.shared.make_room(&mut all, &module);
        }
        let its = all.entry(id).or_insert_with(|| Its {
            module,
            summary: Some(sent),
            leave: Vec::new(),
            sent: None,
        });
        (its.leave, its.sent) = (leave, Some(p));
        its.settle();
        Ok(id)
    }

    async fn accept(&self, id: TransferId, dest: Option<PathBuf>) -> Result<()> {
        let link = self.owner(id)?;
        let dest = dest.map(|d| {
            std::fs::create_dir_all(&d)?;
            link.give(&d, true)
        });
        let (dest_dir, leave) = dest.transpose()?.unzip();
        // Before it's told: the first file may be there before the answer.
        let leave = leave.flatten().into_iter();
        let hold = |its: &mut Its| its.leave.extend(leave);
        let held = self.shared.transfers.lock().unwrap().get_mut(&id).map(hold);
        held.ok_or_else(|| not_found(id))?;
        let params = AcceptParams {
            id,
            files: None,
            dest_dir,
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

    async fn retry(&self, id: TransferId) -> Result<TransferId> {
        let its = |put: Option<SendParams>| {
            let mut all = self.shared.transfers.lock().unwrap();
            let its = all.get_mut(&id)?;
            let over = its.summary.as_ref().is_some_and(|t| t.status.is_final());
            let had = its.sent.take_if(|_| over);
            its.sent = its.sent.take().or(put);
            had
        };
        // Once, however often that's asked for.
        let p = its(None).ok_or_else(|| {
            let why = "Only what was sent from here and is over can be sent again.";
            IpcError::Protocol(why.into())
        })?;
        match self.send_as(p.clone()).await {
            Ok(new) => self.remove(id).await.map(|()| new),
            Err(e) => {
                its(Some(p));
                Err(e)
            }
        }
    }

    async fn remove(&self, id: TransferId) -> Result<()> {
        // It may have been restarted since, and know nothing of this one.
        match self.tell(methods::REMOVE, id).await {
            Err(e) if !self.get(id).await?.status.is_final() => return Err(e),
            _ => {}
        }
        let mut all = self.shared.transfers.lock().unwrap();
        if let Some(its) = all.get_mut(&id) {
            if its.summary.take().is_some() {
                let _ = self.shared.events.send(Event::removed(id));
            }
            its.settle();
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
    /// Its switch there, if it has one.
    setting: Option<&'static str>,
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
                let link = self.link(&id)?;
                link.call::<bool>(module::ACT, act).await?;
                *link.showed.lock().unwrap() = None;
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
                let link = self.ready(&id).await?;
                let said = link.call(module::CALL, call).await;
                *link.showed.lock().unwrap() = None;
                said
            }
            "module.choose" => {
                #[derive(Deserialize)]
                struct Choose {
                    id: String,
                    trusted: Option<bool>,
                    folders: Option<Vec<PathBuf>>,
                    always: Option<bool>,
                    update: Option<bool>,
                }
                let new: Choose = params(p)?;
                if new.folders.iter().flatten().any(|f| !f.is_dir()) {
                    return Err(IpcError::InvalidParams("That isn't a folder.".into()));
                }
                let light = |c: &mut Choice| {
                    c.always = new.always.unwrap_or(c.always);
                    c.update = new.update.unwrap_or(c.update);
                };
                if new.trusted.is_none() && new.folders.is_none() {
                    // Nothing has to stop or start for that.
                    self.running(&new.id)?;
                    self.chose(&new.id, light)?;
                    return Ok(serde_json::Value::Null);
                }
                let choose = |c: &mut Choice| {
                    light(c);
                    c.trusted = new.trusted.unwrap_or(c.trusted);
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
                let sig = self
                    .identity
                    .sign(Purpose::Module, &[&module::signed(&id, &data)]);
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
                self.update(&params::<Update>(p)?.id, true).await?;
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
impl Shared {
    /// Without the rest of FileShare.
    fn alone(place: Place, host: Weak<Modules>) -> Self {
        Self {
            people: Arc::new(People::open(&place.dir, Arc::default())),
            place,
            backend: Default::default(),
            cfg: Default::default(),
            events: broadcast::channel(16).0,
            transfers: Default::default(),
            node: Default::default(),
            reachable: Default::default(),
            changers: Default::default(),
            host,
            shut: watch::channel(false).1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    fn about(id: &str) -> Manifest {
        let about = serde_json::json!({
            "id": id, "name": "Nice", "type": "service", "version": "1.0",
            "interface": module::INTERFACE, "capabilities": ["receive", "send"],
        });
        serde_json::from_value(about).unwrap()
    }

    /// A change of settings doesn't end a module that's busy with files. It
    /// hears of it afterwards.
    #[tokio::test(start_paused = true)]
    async fn a_busy_module_hears_of_settings_later() {
        let shared = Arc::new(Shared::alone(Place::default(), Weak::new()));
        let rename = |name: &str| {
            shared.cfg.write().unwrap().node.display_name = Some(name.into());
        };
        rename("one");
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let slot = Arc::new(Mutex::new(Slot::default()));
        // It gets busy with files right when it's told for the first time, and has
        // no time for anything else then.
        let (busy, names) = (slot.clone(), Arc::new(Mutex::new(Vec::new())));
        let heard = names.clone();
        tokio::spawn(async move {
            let (read, mut write) = tokio::io::split(theirs);
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let ask: serde_json::Value = serde_json::from_str(&line).unwrap();
                let result = match ask["method"].as_str().unwrap() {
                    module::HELLO => serde_json::to_value(module::Side::of_module()).unwrap(),
                    module::CONFIGURE => {
                        let mut names = heard.lock().unwrap();
                        names.push(ask["params"]["name"].as_str().unwrap().to_string());
                        if names.len() == 2 {
                            let live = busy.lock().unwrap().live.clone().unwrap();
                            live.uses.lock().unwrap().now = 1;
                            continue;
                        }
                        true.into()
                    }
                    module::VIEW => serde_json::to_value(View::default()).unwrap(),
                    _ => true.into(),
                };
                let answer = serde_json::json!({
                    "jsonrpc": "2.0", "id": ask["id"], "result": result,
                });
                let _ = write.write_all(format!("{answer}\n").as_bytes()).await;
            }
        });
        let (about, chosen) = (about("a"), Chosen::default());
        let wait = async |secs| tokio::time::sleep(Duration::from_secs(secs)).await;
        let stop = std::pin::pin!(std::future::pending::<()>());
        let its = attend(&shared, &about, &chosen, &slot, Box::new(ours), None, stop);
        let user = async {
            wait(5).await;
            rename("two");
            wait(200).await;
            rename("three");
            wait(200).await;
            assert_eq!(*names.lock().unwrap(), ["one", "two"]);
            let live = slot.lock().unwrap().live.clone().unwrap();
            live.uses.lock().unwrap().now = 0;
            wait(60).await;
            assert_eq!(*names.lock().unwrap(), ["one", "two", "three"]);
        };
        tokio::select! {
            end = its => panic!("it ended: {end:?}"),
            () = user => {}
        }
    }

    /// Ideally each module speaks for its own transfers only, and what it says
    /// is marked as the module's. So for all that two modules can say of the
    /// same number, in any order, and with the user taking it off the list:
    /// it stays with the one that told of it first, what the other says
    /// changes nothing, and none of it looks like a device the user knows.
    #[tokio::test]
    async fn modules_speak_only_of_their_own_transfers() {
        let friend = Identity::generate().peer_id();
        let shared = Arc::new(Shared::alone(Place::default(), Weak::new()));
        let events = shared.events.clone();
        let known = ledger::Ledger::new("x://");
        let files = vec![ledger::file(0, "a\u{202e}gpj.exe", 9)];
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
                    off |= all
                        .get_mut(&id)
                        .and_then(|its| its.summary.take())
                        .is_some();
                    continue;
                };
                let module = ["a", "b"][step % 2];
                shared.saw(&about(module), None, said.clone());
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
