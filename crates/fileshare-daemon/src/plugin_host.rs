//! Plugins (`docs/PLUGINS.md`): programs that add other kinds of transfers,
//! installed by the user, started and watched here. Nothing of a plugin runs
//! before the user has seen what it is and said yes: `plugin.fetch` gets a
//! package and tells what's in it, `plugin.install` takes it.

use crate::config::DaemonConfig;
use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, TransferSummary},
    manifest::TransferId,
    store::Status,
};
use fileshare_ipc::{
    codes, methods,
    plugin::{self, Manifest, PluginLink, PluginSettings, View},
    AcceptParams, IpcError, MethodHandler, Result, SendParams, TransferBridge, TransferIdParams,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::{broadcast, watch},
    task::JoinHandle,
    time::timeout,
};

/// What a package may take up, unpacked.
const MAX_PACKAGE: u64 = 500 * 1024 * 1024;
/// Shorter than a client waits for an answer.
const FETCH_WITHIN: Duration = Duration::from_secs(40);
/// How long a plugin has to finish up when told to stop.
const STOP_WITHIN: Duration = Duration::from_secs(3);
/// How often the configuration is compared with what a plugin was told.
const TICK: Duration = Duration::from_secs(2);
const RESTART_AFTER: Duration = Duration::from_secs(1);
const RESTART_AFTER_MAX: Duration = Duration::from_secs(300);
/// Addresses that mean something else.
const TAKEN: [&str; 6] = ["blip", "bluetooth", "fileshare", "file", "http", "https"];

type Transfers = HashMap<TransferId, Option<(String, TransferSummary)>>;

/// What the running plugins share.
struct Shared {
    dir: PathBuf,
    cfg: Arc<RwLock<DaemonConfig>>,
    events: broadcast::Sender<Event>,
    /// Every transfer the plugins told of, with the plugin's id. `None` once
    /// removed: word of it may still be on its way.
    transfers: Mutex<Transfers>,
    shut: watch::Receiver<bool>,
}

#[derive(Default)]
struct Slot {
    link: Option<Arc<PluginLink>>,
    problem: Option<String>,
}

struct Installed {
    manifest: Manifest,
    slot: Arc<Mutex<Slot>>,
    stop: watch::Sender<bool>,
    task: JoinHandle<()>,
}

/// A fetched package waiting for the user's yes.
struct Fetched {
    token: u64,
    manifest: Manifest,
}

pub struct Plugins {
    shared: Arc<Shared>,
    installed: Mutex<BTreeMap<String, Installed>>,
    /// Held while plugins come and go. Counts the packages fetched.
    fetched: tokio::sync::Mutex<(u64, Option<Fetched>)>,
}

impl Plugins {
    /// Start what's installed in `dir`.
    pub fn start(
        dir: PathBuf,
        cfg: Arc<RwLock<DaemonConfig>>,
        shut: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let me = Arc::new(Self {
            shared: Arc::new(Shared {
                dir,
                cfg,
                events: broadcast::channel(4096).0,
                transfers: Mutex::default(),
                shut,
            }),
            installed: Mutex::default(),
            fetched: Default::default(),
        });
        let entries = std::fs::read_dir(&me.shared.dir).into_iter().flatten();
        for path in entries.flatten().map(|e| e.path()) {
            let id = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !valid_id(id) || !path.is_dir() {
                continue;
            }
            match manifest(&path) {
                Ok(m) if m.id == id => me.launch(m),
                Ok(m) => tracing::warn!(id, says = m.id, "plugin in the wrong folder"),
                Err(e) => tracing::warn!(id, "ignoring a plugin: {e}"),
            }
        }
        me
    }

    fn launch(&self, manifest: Manifest) {
        let (stop, stopped) = watch::channel(false);
        let slot = Arc::<Mutex<Slot>>::default();
        let run = keep_running(self.shared.clone(), manifest.clone(), slot.clone(), stopped);
        let id = manifest.id.clone();
        let entry = Installed {
            manifest,
            slot,
            stop,
            task: tokio::spawn(run),
        };
        self.installed.lock().unwrap().insert(id, entry);
    }

    /// Stop a plugin and wait until it's gone. `false` if there's none.
    async fn halt(&self, id: &str) -> bool {
        let Some(p) = self.installed.lock().unwrap().remove(id) else {
            return false;
        };
        let _ = p.stop.send(true);
        let _ = p.task.await;
        true
    }

    fn link(&self, id: &str) -> Result<Arc<PluginLink>> {
        let all = self.installed.lock().unwrap();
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
        let all: Vec<_> = self
            .installed
            .lock()
            .unwrap()
            .values()
            .map(|p| p.manifest.clone())
            .collect();
        let views = all.into_iter().map(|manifest| async move {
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
            Listed { manifest, view }
        });
        futures::future::join_all(views).await
    }

    async fn fetch(&self, from: String) -> Result<Offer> {
        let mut fetched = self.fetched.lock().await;
        fetched.1 = None;
        let to = self.shared.dir.join(".new");
        let (manifest, from) = blocking(move || {
            let (from, package) = open(&from)?;
            clear(&to)?;
            std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
            Ok((unpack(package, &to)?, from))
        })
        .await?;
        let installed = self.installed.lock().unwrap();
        let current = installed.get(&manifest.id);
        let current = current.map(|p| p.manifest.version.clone());
        fetched.0 += 1;
        let token = fetched.0;
        fetched.1 = Some(Fetched {
            token,
            manifest: manifest.clone(),
        });
        Ok(Offer {
            token,
            manifest,
            from,
            installed: current,
        })
    }

    async fn install(&self, token: u64) -> Result<()> {
        let mut fetched = self.fetched.lock().await;
        let new = fetched.1.take_if(|f| f.token == token);
        let gone =
            || IpcError::InvalidParams("Another plugin was fetched since. Try again.".into());
        let manifest = new.ok_or_else(gone)?.manifest;
        self.halt(&manifest.id).await;
        let (dir, id) = (self.shared.dir.clone(), manifest.id.clone());
        let put = blocking(move || {
            let (old, at) = (dir.join(".old"), dir.join(&id));
            clear(&old)?;
            if at.exists() {
                std::fs::rename(&at, &old).map_err(|e| e.to_string())?;
            }
            if let Err(e) = std::fs::rename(dir.join(".new"), &at) {
                let _ = std::fs::rename(&old, &at);
                return Err(e.to_string());
            }
            // The new one is in place; leftovers go the next time.
            let _ = clear(&old);
            Ok(())
        });
        let put = put.await;
        // Whichever is there now: the new one, or the old one again.
        if let Ok(m) = self::manifest(&self.shared.dir.join(&manifest.id)) {
            tracing::info!(plugin = m.id, version = m.version, "starting plugin");
            self.launch(m);
        }
        put
    }

    async fn remove_plugin(&self, id: String) -> Result<()> {
        let _busy = self.fetched.lock().await;
        if !valid_id(&id) || !self.halt(&id).await {
            return Err(IpcError::NotFound(format!("There's no plugin {id:?}.")));
        }
        self.shared.forget(&id);
        let dir = self.shared.dir.clone();
        blocking(move || {
            clear(&data_dir(&dir, &id))?;
            clear(&dir.join(&id))
        })
        .await
    }
}

fn not_found(id: TransferId) -> IpcError {
    IpcError::NotFound(format!("transfer {id} not found"))
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> std::result::Result<T, String> + Send + 'static,
) -> Result<T> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|e| IpcError::Protocol(e.to_string()))?
        .map_err(IpcError::Protocol)
}

/// Remove a folder that may not be there.
fn clear(dir: &Path) -> std::result::Result<(), String> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(format!("{}: {e}", dir.display())),
        _ => Ok(()),
    }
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

    fn forget(&self, plugin: &str) {
        for known in self.transfers.lock().unwrap().values_mut() {
            if known.as_ref().is_some_and(|(p, _)| p == plugin) {
                *known = None;
            }
        }
    }
}

fn data_dir(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.data"))
}

/// Run a plugin until told to stop, again whenever it ends.
async fn keep_running(
    shared: Arc<Shared>,
    manifest: Manifest,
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
        let ended = run_once(&shared, &manifest, &slot, stop.as_mut()).await;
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

/// `None` when told to stop, else how it ended.
async fn run_once(
    shared: &Shared,
    manifest: &Manifest,
    slot: &Mutex<Slot>,
    mut stop: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) -> Result<Option<String>> {
    let id = &manifest.id;
    let dir = shared.dir.join(id);
    let data = data_dir(&shared.dir, id);
    std::fs::create_dir_all(&data)?;
    let mut command = Command::new(dir.join(&manifest.program));
    command
        .current_dir(&dir)
        .env(plugin::DATA_DIR, &data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = command.spawn()?;
    let piped = || io::Error::other("no pipe");
    let stream = tokio::io::join(
        child.stdout.take().ok_or_else(piped)?,
        child.stdin.take().ok_or_else(piped)?,
    );
    if let Some(err) = child.stderr.take() {
        let id = id.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tracing::info!(plugin = id, "{line}");
            }
        });
    }
    let (tx, mut events) = broadcast::channel(4096);
    let mut told = shared.settings();
    let link = tokio::select! {
        _ = stop.as_mut() => return Ok(None),
        link = PluginLink::open(stream, tx, &told) => match link {
            Ok(link) => Arc::new(link),
            Err(e) => {
                let ended = timeout(STOP_WITHIN, child.wait()).await;
                return match ended {
                    Ok(Ok(status)) => Ok(Some(status.to_string())),
                    _ => Err(e),
                };
            }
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
    let ended = timeout(STOP_WITHIN, child.wait()).await;
    if ended.is_err() {
        let _ = child.kill().await;
    }
    Ok((!stopped).then(|| match ended {
        Ok(Ok(status)) => status.to_string(),
        _ => "it closed the connection".into(),
    }))
}

#[async_trait]
impl TransferBridge for Plugins {
    fn name(&self) -> &'static str {
        "Plugin"
    }

    fn handles(&self, to: &str) -> bool {
        let id = to.split_once("://").map(|(id, _)| id.to_ascii_lowercase());
        id.is_some_and(|id| self.installed.lock().unwrap().contains_key(&id))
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
        self.shared.transfers.lock().unwrap().insert(id, None);
        Ok(())
    }
}

/// An installed plugin and what it shows.
#[derive(Serialize)]
struct Listed {
    #[serde(flatten)]
    manifest: Manifest,
    view: View,
}

/// A fetched package, for the user to decide about.
#[derive(Serialize)]
struct Offer {
    token: u64,
    #[serde(flatten)]
    manifest: Manifest,
    from: String,
    /// The version it would replace.
    installed: Option<String>,
}

fn params<T: DeserializeOwned>(v: serde_json::Value) -> Result<T> {
    serde_json::from_value(v).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

#[async_trait]
impl MethodHandler for Plugins {
    async fn call(&self, method: &str, p: serde_json::Value) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        struct Fetch {
            from: String,
        }
        #[derive(Deserialize)]
        struct Install {
            token: u64,
        }
        #[derive(Deserialize)]
        struct Remove {
            id: String,
        }
        #[derive(Deserialize)]
        struct Act {
            id: String,
            #[serde(flatten)]
            act: plugin::Act,
        }
        match method {
            "plugin.list" => return Ok(serde_json::to_value(self.list().await)?),
            "plugin.fetch" => {
                let offer = self.fetch(params::<Fetch>(p)?.from).await?;
                return Ok(serde_json::to_value(offer)?);
            }
            "plugin.install" => self.install(params::<Install>(p)?.token).await?,
            "plugin.remove" => self.remove_plugin(params::<Remove>(p)?.id).await?,
            plugin::ACT => {
                let Act { id, act } = params(p)?;
                self.link(&id)?.call::<bool>(plugin::ACT, act).await?;
            }
            other => {
                return Err(IpcError::Rpc {
                    code: codes::METHOD_NOT_FOUND,
                    message: format!("unknown method {other:?}"),
                })
            }
        }
        Ok(serde_json::Value::Null)
    }
}

// ---- packages ---------------------------------------------------------------

fn valid_id(id: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    (2..=32).contains(&id.len()) && id.chars().all(ok) && id.starts_with(|c: char| c != '-')
}

/// A plugin's description of itself, checked.
fn manifest(dir: &Path) -> std::result::Result<Manifest, String> {
    let at = dir.join("plugin.json");
    let text = std::fs::read(&at).map_err(|_| "this isn't a FileShare plugin".to_string())?;
    let m: Manifest = serde_json::from_slice(&text).map_err(|e| format!("plugin.json: {e}"))?;
    if !valid_id(&m.id) || TAKEN.contains(&m.id.as_str()) {
        return Err(format!("plugin.json: {:?} can't be a plugin's id", m.id));
    }
    let shown = [&m.name, &m.version, &m.description];
    let shown = shown.into_iter().chain(&m.homepage);
    if m.name.trim().is_empty() || shown.flat_map(|s| s.chars()).any(char::is_control) {
        return Err("plugin.json: its name or description can't be shown".into());
    }
    let inside = (m.program.components()).all(|c| matches!(c, Component::Normal(_)));
    if !inside || !dir.join(&m.program).is_file() {
        return Err(format!("its program {} is missing", m.program.display()));
    }
    Ok(m)
}

#[derive(Debug, PartialEq, Eq)]
enum Source {
    File(PathBuf),
    Url(String),
}

/// What the user typed: a package's path or link, or the GitHub project that
/// publishes it (`owner/name` or its address).
fn source(from: &str) -> std::result::Result<Source, String> {
    let from = from.trim();
    if Path::new(from).is_absolute() {
        return Ok(Source::File(from.into()));
    }
    let project = from
        .strip_prefix("https://github.com/")
        .unwrap_or(from)
        .trim_end_matches('/');
    let named = |s: &str| {
        let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
        !s.is_empty() && !s.starts_with('.') && s.chars().all(ok)
    };
    if let Some((owner, name)) = project.split_once('/') {
        if named(owner) && named(name) {
            return Ok(Source::Url(format!(
                "https://github.com/{owner}/{name}/releases/latest/download/{name}-{}-{}.tar.gz",
                std::env::consts::OS,
                std::env::consts::ARCH,
            )));
        }
    }
    if from.starts_with("https://") {
        return Ok(Source::Url(from.into()));
    }
    Err("Give a GitHub project (owner/name), an https:// link or a package's full path.".into())
}

/// The package, and where it really comes from.
fn open(from: &str) -> std::result::Result<(String, Box<dyn Read>), String> {
    let url = match source(from)? {
        Source::File(path) => {
            let shown = path.display().to_string();
            let file = std::fs::File::open(&path).map_err(|e| format!("{shown}: {e}"))?;
            return Ok((shown, Box::new(io::BufReader::new(file))));
        }
        Source::Url(url) => url,
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(FETCH_WITHIN))
        .build()
        .into();
    match agent.get(&url).call() {
        Ok(r) => Ok((url, Box::new(r.into_body().into_reader()))),
        Err(ureq::Error::StatusCode(404)) => {
            Err(format!("There's no package for this computer at {url}"))
        }
        Err(e) => Err(format!("Couldn't get {url}: {e}")),
    }
}

/// Unpack a `.tar.gz` into the empty folder `to`: files and folders only,
/// and none outside it.
fn unpack(package: impl Read, to: &Path) -> std::result::Result<Manifest, String> {
    let bad = |e: io::Error| format!("The package can't be read: {e}");
    let mut left = MAX_PACKAGE;
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(package));
    for entry in archive.entries().map_err(bad)? {
        let mut entry = entry.map_err(bad)?;
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            continue;
        }
        let path = entry.path().map_err(bad)?.display().to_string();
        if !kind.is_file() && !kind.is_dir() {
            return Err(format!("The package has a link or device in it: {path}"));
        }
        left = left
            .checked_sub(entry.size())
            .ok_or("The package is too big.")?;
        if !entry.unpack_in(to).map_err(bad)? {
            return Err(format!("The package reaches outside its folder: {path}"));
        }
    }
    manifest(to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(files: &[(&str, &str)]) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (name, text) in files {
            let mut h = tar::Header::new_gnu();
            // Written as is: `set_path` refuses what a hostile package has.
            h.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            h.set_size(text.len() as u64);
            h.set_mode(0o4755);
            h.set_cksum();
            tar.append(&h, text.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }

    const JSON: &str = r#"{"id":"echo","name":"Echo","version":"1","program":"bin/echo"}"#;

    #[test]
    fn packages_stay_in_their_folder() {
        let dir = tempfile::tempdir().unwrap();
        let to = |name: &str| {
            let to = dir.path().join(name);
            std::fs::create_dir(&to).unwrap();
            to
        };
        let good = package(&[("plugin.json", JSON), ("bin/echo", "x")]);
        let at = to("good");
        assert_eq!(unpack(&good[..], &at).unwrap().id, "echo");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = at.join("bin/echo").metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o7111, 0o111, "runs, but not as someone else");
        }
        let out = package(&[("../out", "x"), ("plugin.json", JSON), ("bin/echo", "x")]);
        assert!(unpack(&out[..], &to("bad")).is_err());
        assert!(!dir.path().join("out").exists());

        let missing = package(&[("plugin.json", JSON)]);
        assert!(unpack(&missing[..], &to("missing")).is_err());
        for (i, (was, is)) in [
            (r#""echo""#, r#""blip""#),
            (r#""echo""#, r#""../x""#),
            ("bin/echo", "/bin/sh"),
            ("bin/echo", "../../bin/sh"),
        ]
        .iter()
        .enumerate()
        {
            let json = JSON.replacen(was, is, 1);
            let p = package(&[("plugin.json", &json), ("bin/echo", "x")]);
            assert!(unpack(&p[..], &to(&i.to_string())).is_err(), "{json}");
        }
        assert!(unpack(&b"not a package"[..], &to("junk")).is_err());
    }

    #[test]
    fn sources_are_projects_links_and_files() {
        let latest = Source::Url(format!(
            "https://github.com/me/thing/releases/latest/download/thing-{}-{}.tar.gz",
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
        assert_eq!(source("me/thing").unwrap(), latest);
        assert_eq!(source(" https://github.com/me/thing/ ").unwrap(), latest);
        let link = "https://example.org/a/b.tar.gz";
        assert_eq!(source(link).unwrap(), Source::Url(link.into()));
        let file = std::env::temp_dir().join("p.tar.gz");
        let typed = file.to_str().unwrap();
        assert_eq!(source(typed).unwrap(), Source::File(file.clone()));
        for no in ["", "thing", "http://example.org/p", "../me", "a/b/c"] {
            assert!(source(no).is_err(), "{no}");
        }
    }
}
