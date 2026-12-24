//! Added modules: getting a package and what's in it.
#![cfg_attr(feature = "app-store", allow(dead_code))]

use super::{wasm, Choice, Modules, Runs};
use fileshare_core::engine::change::Does;
use fileshare_ipc::{
    module::{older, Capability, Manifest, Need, Uses, Version, INTERFACE},
    IpcError, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

/// What a package may take up, unpacked.
const MAX_PACKAGE: u64 = 500 * 1024 * 1024;
/// For a module and all it needs. Shorter than a client waits for an answer.
const FETCH_WITHIN: Duration = Duration::from_secs(40);
/// How often to look whether it's time to look for newer versions, and how
/// often that is.
const LOOK_EVERY: Duration = Duration::from_secs(5 * 60);
const UPDATE_EVERY: u64 = 24 * 3600;
/// The same for one that can't be used as it is.
const REPAIR_EVERY: u64 = 3600;
/// What isn't a module users can add: the built-in ones, also those this build
/// doesn't have, and addresses that mean something else.
const TAKEN: [&str; 19] = [
    "bluetooth",
    "dedup",
    "file",
    "fileshare",
    "http",
    "https",
    "ice",
    "kad",
    "lan",
    "mailbox",
    "mainline",
    "module",
    "nostr",
    "quic",
    "relay",
    "rendezvous",
    "tcp",
    "webrtc",
    "zstd",
];

/// A package that was fetched, unpacked.
struct New {
    manifest: Manifest,
    at: PathBuf,
    /// What was typed for it, or its file.
    from: String,
    /// See [`Choice`].
    link: Option<String>,
    tag: Option<String>,
}

/// Those that wait for the user's yes: the one asked for, and those it needs.
struct Waiting {
    token: u64,
    all: Vec<New>,
}

/// Held while modules come and go. Counts the packages fetched.
pub type Fetched = tokio::sync::Mutex<Counted>;

#[derive(Default)]
pub struct Counted(u64, Option<Waiting>);

/// Fetched packages, for the user to decide about.
#[derive(Serialize)]
pub struct Offer {
    token: u64,
    #[serde(flatten)]
    module: Offered,
    /// What it needs that isn't there, or is too old. It's installed with it.
    with: Vec<Offered>,
}

#[derive(Serialize)]
struct Offered {
    #[serde(flatten)]
    manifest: Manifest,
    from: String,
    /// The version it would replace.
    installed: Option<String>,
    /// What the user has to allow, if that one wasn't allowed it already.
    asks: Vec<&'static str>,
}

/// A module that's there.
struct Here {
    version: String,
    built_in: bool,
}

impl Modules {
    /// Start the modules that came with the app and those that were added.
    pub(super) fn launch_added(&self) {
        // One that was added when the app didn't have it yet gives way.
        let all = packages(self.bundled.as_deref()).map(|(m, at)| (m, Runs::Bundled(at)));
        let added = packages(Some(&self.shared.dir)).map(|(m, at)| (m, Runs::Added(at)));
        for (m, runs) in all.chain(added.filter(|_| cfg!(not(feature = "app-store")))) {
            if !self.is_built_in(&m.id) {
                self.launch(m, runs);
            }
        }
    }

    fn is_built_in(&self, id: &str) -> bool {
        let all = self.all.lock().unwrap();
        let added = |p: &super::Running| matches!(p.runs, Runs::Added(_));
        all.get(id).is_some_and(|p| !added(p))
    }

    /// Stop a module and wait until it's gone. `false` if there's none.
    pub(super) async fn halt(&self, id: &str) -> bool {
        let Some(p) = self.all.lock().unwrap().remove(id) else {
            return false;
        };
        let _ = p.stop.send(true);
        let _ = p.task.await;
        true
    }

    /// The modules there are and can be used, for [`gather`].
    fn here(&self) -> HashMap<String, Here> {
        let quiet = self.built_in.iter().filter(|b| b.runs.is_none());
        let quiet = quiet.map(|b| (b.module.about(), true));
        let all = self.all.lock().unwrap();
        let running = all.values().filter(|p| p.runs.unusable().is_none());
        let running = running.map(|p| (p.manifest.clone(), !matches!(p.runs, Runs::Added(_))));
        let all = quiet.chain(running).map(|(m, built_in)| {
            let version = m.version;
            (m.id, Here { version, built_in })
        });
        all.collect()
    }

    /// What installing this means.
    fn offered(&self, new: &New) -> Offered {
        let all = self.all.lock().unwrap();
        let current = all.get(&new.manifest.id);
        let had = current.map(|p| {
            let trusted = p.chosen.read().unwrap().trusted;
            (asks(&p.manifest), trusted)
        });
        let (had, trusted) = had.unwrap_or_default();
        let mut asks = asks(&new.manifest);
        asks.retain(|a| !trusted && !had.contains(a));
        Offered {
            manifest: new.manifest.clone(),
            from: new.from.clone(),
            installed: current.map(|p| p.manifest.version.clone()),
            asks,
        }
    }

    pub(super) async fn fetch(&self, from: String) -> Result<Offer> {
        let mut fetched = self.fetched.lock().await;
        fetched.1 = None;
        let (to, here) = (self.shared.dir.join(".new"), self.here());
        let all = blocking(move || gather(&from, None, &to, &here)).await?;
        let mut offered = all.iter().map(|new| self.offered(new));
        let module = offered.next().ok_or(IpcError::Closed)?;
        let with = offered.collect();
        fetched.0 += 1;
        let token = fetched.0;
        fetched.1 = Some(Waiting { token, all });
        Ok(Offer {
            token,
            module,
            with,
        })
    }

    pub(super) async fn install(&self, token: u64) -> Result<()> {
        let mut fetched = self.fetched.lock().await;
        let new = fetched.1.take_if(|f| f.token == token);
        let gone =
            || IpcError::InvalidParams("Another module was fetched since. Try again.".into());
        let put = self.put_in_place(new.ok_or_else(gone)?.all).await;
        let _ = clear(&self.shared.dir.join(".new"));
        put
    }

    /// Install packages, or replace what's there, those others need first.
    /// That's called with `fetched` held.
    async fn put_in_place(&self, all: Vec<New>) -> Result<()> {
        for new in &all {
            self.idle(&new.manifest)?;
            self.suits_others(&new.manifest, &all)?;
            if self.helper_is_busy(&new.manifest.id) {
                let why = format!("{}'s helper is being set up.", new.manifest.name);
                return Err(IpcError::Protocol(why));
            }
        }
        for new in all.into_iter().rev() {
            let id = new.manifest.id;
            self.halt(&id).await;
            let mut choice = Choice::load(&self.shared.dir, &id);
            choice.from = new.link;
            choice.tag = new.tag;
            choice.checked = now();
            choice.newer = None;
            choice.save(&self.shared.dir, &id)?;
            let (dir, name) = (self.shared.dir.clone(), id.clone());
            let put = blocking(move || {
                let (old, at) = (dir.join(".old"), dir.join(&name));
                clear(&old)?;
                if at.exists() {
                    std::fs::rename(&at, &old).map_err(|e| e.to_string())?;
                }
                if let Err(e) = std::fs::rename(&new.at, &at) {
                    let _ = std::fs::rename(&old, &at);
                    return Err(e.to_string());
                }
                // The new one is in place; leftovers go the next time.
                let _ = clear(&old);
                Ok(())
            });
            let put = put.await;
            // Whichever is there now: the new one, or the old one again.
            let at = self.shared.dir.join(&id);
            if let Some(m) = about(&at) {
                tracing::info!(module = m.id, version = m.version, "starting module");
                self.launch(m, Runs::Added(at));
            }
            put?;
        }
        Ok(())
    }

    /// Whether those that need this module can use this version of it: an
    /// error says which can't. Those in `all` are replaced with it.
    fn suits_others(&self, new: &Manifest, all: &[New]) -> Result<()> {
        let there = self.all.lock().unwrap();
        let stay = there.values().map(|p| &p.manifest);
        let mut stay = stay.filter(|m| !all.iter().any(|n| n.manifest.id == m.id));
        let breaks = |m: &&Manifest| {
            let mut uses = m.uses.iter().filter(|u| !u.optional && u.id == new.id);
            uses.any(|u| !u.takes(&new.version))
        };
        match stay.find(breaks) {
            Some(by) => Err(IpcError::InvalidParams(format!(
                "{} can't use {} {} yet. Update or remove that first.",
                by.name, new.name, new.version
            ))),
            None => Ok(()),
        }
    }

    /// `false` if it's still there until its helper is gone: how that goes is
    /// in the list of modules.
    pub(super) async fn remove_module(&self, id: &str, leave_helper: bool) -> Result<bool> {
        let (about, runs) = self.running(id)?;
        if !matches!(runs, Runs::Added(_)) {
            let why = format!("{} is part of FileShare.", about.name);
            return Err(IpcError::InvalidParams(why));
        }
        self.unneeded(&about)?;
        let service = about.service.as_ref();
        if !leave_helper && service.is_some_and(|s| s.socket.exists()) {
            self.set_helper(id, false, true)?;
            return Ok(false);
        }
        self.take_out(id).await?;
        Ok(true)
    }

    /// Whether no other module needs this one: an error says which does.
    fn unneeded(&self, about: &Manifest) -> Result<()> {
        let all = self.all.lock().unwrap();
        let needs = |m: &Manifest| m.uses.iter().any(|u| u.id == about.id && !u.optional);
        let by = all.values().map(|p| &p.manifest).find(|m| needs(m));
        match by {
            Some(by) => Err(IpcError::InvalidParams(format!(
                "{} needs {}. Remove that first.",
                by.name, about.name
            ))),
            None => Ok(()),
        }
    }

    pub(super) async fn take_out(&self, id: &str) -> Result<()> {
        let _busy = self.fetched.lock().await;
        if self.is_built_in(id) || !self.halt(id).await {
            return Err(IpcError::NotFound(format!(
                "There's no module {id:?} to remove."
            )));
        }
        self.shared.forget(id);
        let (dir, id) = (self.shared.dir.clone(), id.to_string());
        blocking(move || {
            wasm::forget(&dir, &id);
            Choice::forget(&dir, &id);
            clear(&data_dir(&dir, &id))?;
            clear(&dir.join(&id))
        })
        .await
    }

    /// Look for newer versions of what was added from the internet: once a
    /// day, or sooner if a module can't be used.
    pub(super) async fn keep_up_to_date(self: Arc<Self>) {
        let mut shut = self.shared.shut.clone();
        loop {
            tokio::select! {
                _ = shut.wait_for(|s| *s) => return,
                () = tokio::time::sleep(LOOK_EVERY) => {}
            }
            let node = self.shared.node.get();
            if !self.shared.cfg.read().unwrap().modules.update
                || node.is_none_or(|n| n.is_metered())
            {
                continue;
            }
            let due: Vec<String> = {
                let all = self.all.lock().unwrap();
                let due = all.iter().filter(|(_, p)| {
                    let c = p.chosen.read().unwrap();
                    let every = match p.runs.unusable() {
                        Some(_) => REPAIR_EVERY,
                        None => UPDATE_EVERY,
                    };
                    c.from.is_some() && c.checked.saturating_add(every) < now()
                });
                due.map(|(id, _)| id.clone()).collect()
            };
            for id in due {
                if let Err(e) = self.update(&id).await {
                    tracing::info!(module = id, "looking for a newer version: {e}");
                }
            }
        }
    }

    /// Install a newer version if there is one, or note it if it wants more
    /// than this one, and so the user has to be asked.
    pub(super) async fn update(&self, id: &str) -> Result<()> {
        let _fetched = self.fetched.lock().await;
        let to = self.shared.dir.join(".update");
        let updated = self.update_with(id, to.clone()).await;
        let _ = clear(&to);
        updated
    }

    async fn update_with(&self, id: &str, to: PathBuf) -> Result<()> {
        let (manifest, _) = self.running(id)?;
        let chosen = self.all.lock().unwrap()[id].chosen.clone();
        let Choice { from, tag, .. } = chosen.read().unwrap().clone();
        let from = from.ok_or_else(|| {
            let why = format!("{} wasn't added from the internet.", manifest.name);
            IpcError::InvalidParams(why)
        })?;
        // Also when nothing comes of it, so that it isn't fetched on and on.
        let looked = {
            let mut c = chosen.write().unwrap();
            c.checked = now();
            c.clone()
        };
        looked.save(&self.shared.dir, id)?;
        let here = self.here();
        let all = blocking(move || gather(&from, tag, &to, &here)).await?;
        let newer = all.first().map(|new| new.manifest.version.clone());
        let newer = newer.filter(|v| older(&manifest.version, v));
        let asks = |new: &New| {
            let offered = self.offered(new);
            offered.installed.is_none() || !offered.asks.is_empty()
        };
        if newer.is_some() && !all.iter().any(asks) {
            return self.put_in_place(all).await;
        }
        let choice = {
            let mut c = chosen.write().unwrap();
            if let Some(new) = all.first() {
                c.tag = new.tag.clone();
                c.newer = newer;
            }
            c.clone()
        };
        choice.save(&self.shared.dir, id)
    }
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs())
}

/// What a module gets to do, as the user is asked.
fn asks(m: &Manifest) -> Vec<&'static str> {
    let receives = m.can(Capability::Receive).then_some(RECEIVES);
    receives
        .into_iter()
        .chain(m.needs.iter().map(|n| n.says()))
        .collect()
}

const RECEIVES: &str = "See and change what's in your folder for received files";

/// Get a package, which comes first, and those of the modules it needs that
/// aren't `here`. None if it's still the one `tag` is of.
fn gather(
    from: &str,
    mut tag: Option<String>,
    to: &Path,
    here: &HashMap<String, Here>,
) -> std::result::Result<Vec<New>, String> {
    let until = Instant::now() + FETCH_WITHIN;
    clear(to)?;
    let mut all: Vec<New> = Vec::new();
    let mut todo: Vec<(String, Option<(String, Uses)>)> = vec![(from.into(), None)];
    while let Some((from, wanted)) = todo.pop() {
        let will_do = |m: &Manifest| match &wanted {
            Some((by, u)) if m.id != u.id => Err(format!(
                "{by} needs the module {:?}, but {from} is {:?}.",
                u.id, m.id
            )),
            Some((by, u)) if !u.takes(&m.version) => Err(format!(
                "{by} needs {} {}, but {from} is {}.",
                m.name,
                u.version.as_deref().unwrap_or_default(),
                m.version
            )),
            _ => Ok(()),
        };
        let id = wanted.as_ref().map(|(_, u)| &u.id);
        if let Some(there) = all.iter().find(|new| Some(&new.manifest.id) == id) {
            will_do(&there.manifest)?;
            continue;
        }
        let Some(got) = open(&from, tag.take(), until)? else {
            return Ok(all);
        };
        let at = to.join(all.len().to_string());
        std::fs::create_dir_all(&at).map_err(|e| e.to_string())?;
        let manifest = unpack(got.package, &at)?;
        will_do(&manifest)?;
        if here.get(&manifest.id).is_some_and(|h| h.built_in) {
            return Err(format!(
                "{} is built into FileShare already.",
                manifest.name
            ));
        }
        for u in manifest.uses.iter().filter(|u| !u.optional) {
            let by = &manifest.name;
            if let Some(h) = here.get(&u.id) {
                // Built-in ones have FileShare's version.
                let old = |v: &String| older(&h.version, v);
                if h.built_in && u.version.as_ref().is_some_and(old) {
                    return Err(format!("{by} needs a newer FileShare."));
                }
                if h.built_in || u.takes(&h.version) {
                    continue;
                }
            }
            // Next to a package that's a file, for trying them out.
            let beside = Path::new(&got.from).with_file_name(format!("{}.tar.gz", u.id));
            let beside = beside.is_file().then(|| beside.display().to_string());
            let from = beside.filter(|_| got.link.is_none()).or(u.from.clone());
            let missing = || format!("{by} needs the module {:?}, which isn't here.", u.id);
            todo.push((from.ok_or_else(missing)?, Some((by.clone(), u.clone()))));
        }
        all.push(New {
            manifest,
            at,
            from: got.from,
            link: got.link,
            tag: got.tag,
        });
    }
    Ok(all)
}

/// The packages in a folder, each in one with its module's name. Also those
/// that can't be used, so that the user sees them and why.
fn packages(dir: Option<&Path>) -> impl Iterator<Item = (Manifest, PathBuf)> {
    let entries = dir.and_then(|d| std::fs::read_dir(d).ok()).into_iter();
    let paths = entries.flatten().flatten().map(|e| e.path());
    paths.filter_map(|path| {
        let id = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !valid_id(id) || TAKEN.contains(&id) || !path.is_dir() {
            return None;
        }
        let m = about(&path)?;
        if m.id != id {
            tracing::warn!(id, says = m.id, "ignoring a module with another one's name");
            return None;
        }
        Some((m, path))
    })
}

/// What a package says it is, or what can be understood of that if it's for
/// another version of FileShare.
fn about(package: &Path) -> Option<Manifest> {
    let text = std::fs::read(package.join("module.json")).ok()?;
    if let Ok(m) = serde_json::from_slice(&text) {
        return Some(m);
    }
    let said: serde_json::Map<_, _> = serde_json::from_slice(&text).ok()?;
    let id = said.get("id")?;
    let mut about = serde_json::json!({
        "id": id, "name": id, "type": "service", "version": "", "interface": INTERFACE,
    });
    for (what, is) in said {
        let mut more = about.clone();
        more[what] = is;
        if Manifest::deserialize(&more).is_ok() {
            about = more;
        }
    }
    serde_json::from_value(about).ok()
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

pub fn data_dir(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.data"))
}

fn valid_id(id: &str) -> bool {
    let ok = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
    (2..=32).contains(&id.len()) && id.chars().all(ok) && id.starts_with(|c: char| c != '-')
}

/// A module's description of itself, checked.
pub(super) fn manifest(dir: &Path) -> std::result::Result<Manifest, String> {
    #[derive(Deserialize)]
    struct Made {
        interface: Version,
    }
    let at = dir.join("module.json");
    let text = std::fs::read(&at).map_err(|_| "this isn't a FileShare module".to_string())?;
    let bad = |e: serde_json::Error| format!("module.json: {e}");
    // First, as a newer one may say things that mean nothing here.
    let made: Made = serde_json::from_slice(&text).map_err(bad)?;
    if let Some(why) = made.interface.refused() {
        return Err(why.into());
    }
    let m: Manifest = serde_json::from_slice(&text).map_err(bad)?;
    if !valid_id(&m.id) || TAKEN.contains(&m.id.as_str()) {
        return Err(format!("module.json: {:?} can't be a module's id", m.id));
    }
    let shown = [&m.name, &m.version, &m.description];
    let shown = shown.into_iter().chain(&m.homepage);
    if m.name.trim().is_empty() || shown.flat_map(|s| s.chars()).any(char::is_control) {
        return Err("module.json: its name or description can't be shown".into());
    }
    if !dir.join(wasm::PROGRAM).is_file() {
        return Err(format!("its program {} is missing", wasm::PROGRAM));
    }
    if let Some(service) = &m.service {
        let normal = |c| matches!(c, Component::Normal(_));
        if !service.setup.components().all(normal) || !dir.join(&service.setup).is_file() {
            return Err(format!("its setup {} is missing", service.setup.display()));
        }
        if !m.needs.contains(&Need::Administrator) {
            return Err("module.json: a service needs \"administrator\"".into());
        }
    }
    if m.changes() != Does::default() && !m.needs.contains(&Need::Files) {
        return Err("module.json: one that changes files needs \"files\"".into());
    }
    if let Some(u) = m.uses.iter().find(|u| u.id == m.id || !valid_id(&u.id)) {
        return Err(format!("module.json: it can't use {:?}", u.id));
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
                "https://github.com/{owner}/{name}/releases/latest/download/{name}.tar.gz"
            )));
        }
    }
    if from.starts_with("https://") {
        return Ok(Source::Url(from.into()));
    }
    Err("Give a GitHub project (owner/name), an https:// link or a package's full path.".into())
}

struct Got {
    /// Where it really comes from.
    from: String,
    link: Option<String>,
    tag: Option<String>,
    package: Box<dyn Read>,
}

/// The package. None if it's still the one `tag` is of.
fn open(
    from: &str,
    tag: Option<String>,
    until: Instant,
) -> std::result::Result<Option<Got>, String> {
    let url = match source(from)? {
        Source::File(path) => {
            let from = path.display().to_string();
            let file = std::fs::File::open(&path).map_err(|e| format!("{from}: {e}"))?;
            return Ok(Some(Got {
                from,
                link: None,
                tag: None,
                package: Box::new(io::BufReader::new(file)),
            }));
        }
        Source::Url(url) => url,
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .timeout_global(Some(until.saturating_duration_since(Instant::now())))
        .build()
        .into();
    let mut ask = agent.get(&url);
    if let Some(tag) = tag {
        ask = ask.header("If-None-Match", tag);
    }
    match ask.call() {
        Ok(r) if r.status() == 304 => Ok(None),
        Ok(r) => Ok(Some(Got {
            from: url.clone(),
            link: Some(url),
            tag: (r.headers().get("ETag")).and_then(|t| Some(t.to_str().ok()?.to_string())),
            package: Box::new(r.into_body().into_reader()),
        })),
        Err(ureq::Error::StatusCode(404)) => Err(format!("There's no package at {url}")),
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

    const JSON: &str =
        r#"{"id":"echo","type":"transfer","name":"Echo","version":"1","interface":"1.0"}"#;
    const ROOT: &str = r#"{"id":"echo","type":"service","name":"Echo","version":"1","interface":"1.0",
        "needs":["administrator"],"service":{"setup":"bin/setup","socket":"/run/echo.sock"}}"#;

    #[test]
    fn packages_stay_in_their_folder() {
        let dir = tempfile::tempdir().unwrap();
        let to = |name: &str| {
            let to = dir.path().join(name);
            std::fs::create_dir(&to).unwrap();
            to
        };
        let good = package(&[
            ("module.json", ROOT),
            ("module.wasm", "x"),
            ("bin/setup", "x"),
        ]);
        let at = to("good");
        assert_eq!(unpack(&good[..], &at).unwrap().id, "echo");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = at.join("bin/setup").metadata().unwrap().permissions();
            assert_eq!(mode.mode() & 0o7111, 0o111, "runs, but not as someone else");
        }
        let out = package(&[("../out", "x"), ("module.json", JSON), ("module.wasm", "x")]);
        assert!(unpack(&out[..], &to("bad")).is_err());
        assert!(!dir.path().join("out").exists());

        let missing = package(&[("module.json", JSON)]);
        assert!(unpack(&missing[..], &to("missing")).is_err());
        for (i, (json, was, is)) in [
            (JSON, r#""echo""#, r#""bluetooth""#),
            (JSON, r#""echo""#, r#""../x""#),
            (JSON, r#""transfer""#, r#""magic""#),
            (JSON, r#""1.0""#, r#""99.0""#),
            (JSON, r#""1.0""#, r#""0.9""#),
            (ROOT, "bin/setup", "/bin/sh"),
            (ROOT, "bin/setup", "../../bin/sh"),
            (ROOT, r#""administrator""#, ""),
        ]
        .iter()
        .enumerate()
        {
            let json = json.replacen(was, is, 1);
            let p = package(&[
                ("module.json", &json),
                ("module.wasm", "x"),
                ("bin/setup", "x"),
            ]);
            assert!(unpack(&p[..], &to(&i.to_string())).is_err(), "{json}");
        }
        assert!(unpack(&b"not a package"[..], &to("junk")).is_err());
    }

    #[test]
    fn built_in_modules_keep_their_names() {
        for m in [crate::modules::connections(), crate::modules::services()].concat() {
            let about = m.about();
            assert!(TAKEN.contains(&&*about.id), "{} can be taken", about.id);
            assert!(!about.name.is_empty() && !about.description.is_empty());
        }
    }

    #[test]
    fn sources_are_projects_links_and_files() {
        let latest = "https://github.com/me/thing/releases/latest/download/thing.tar.gz";
        let latest = Source::Url(latest.into());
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
