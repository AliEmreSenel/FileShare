//! Added modules: getting a package and what's in it.
#![cfg_attr(feature = "app-store", allow(dead_code))]

use super::{
    choice::{look_again, sync, Kept, Place},
    wasm, Choice, Modules, Runs,
};
use fileshare_core::{engine::change::Does, manifest::hidden};
use fileshare_ipc::{
    module::{older, Manifest, Need, Uses, Version, INTERFACE},
    IpcError, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};

/// What a module and all it needs may take up, unpacked.
const MAX_UNPACKED: u64 = 500 * 1024 * 1024;
/// And how many files each can have: all are written for sure before it's used.
const MAX_FILES: usize = 10_000;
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
const TAKEN: [&str; 20] = [
    "bluetooth",
    "dedup",
    "file",
    "fileshare",
    "group",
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
#[derive(Clone)]
pub struct New {
    manifest: Manifest,
    at: PathBuf,
    /// What was typed for it, or its file.
    from: String,
    /// See [`Choice`].
    link: Option<String>,
    tag: Option<String>,
}

/// Those that wait for the user's yes: the one asked for, and those it needs.
#[derive(Clone)]
pub struct Waiting {
    token: u64,
    /// With what the user was shown of it.
    all: Vec<(New, Offered)>,
}

#[cfg(test)]
impl Waiting {
    /// What the user sees.
    pub fn offered(&self) -> impl Iterator<Item = &Offered> {
        self.all.iter().map(|(_, offered)| offered)
    }

    /// Its packages are in this folder now.
    pub fn is_in(&mut self, dir: &Path) {
        for (new, _) in &mut self.all {
            new.at = dir.join(new.at.file_name().unwrap());
        }
    }
}

/// Held while modules come and go. Counts the packages fetched.
pub type Fetched = tokio::sync::Mutex<Counted>;

#[derive(Default)]
pub struct Counted(pub u64, pub Option<Waiting>);

/// Fetched packages, for the user to decide about.
#[derive(Serialize)]
pub struct Offer {
    token: u64,
    #[serde(flatten)]
    module: Offered,
    /// What it needs that isn't there, or is too old. It's installed with it.
    with: Vec<Offered>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Offered {
    #[serde(flatten)]
    pub manifest: Manifest,
    pub from: String,
    /// The version it would replace.
    pub installed: Option<String>,
    /// What the user has to allow, if that one wasn't allowed it already.
    pub asks: Vec<String>,
}

/// If it isn't known to come from where the one that's there does.
const TAKES_OVER: &str = "Take the place of the one you have, and use what that has stored. \
                          It may be from someone else";

/// A module that's there.
struct Here {
    version: String,
    built_in: bool,
}

impl Here {
    fn will_do(&self, for_: &Uses) -> bool {
        match (&for_.version, self.built_in) {
            // These have FileShare's version.
            (Some(v), true) => !older(&self.version, v),
            _ => self.built_in || for_.takes(&self.version),
        }
    }
}

/// What it needs and can't use as it is, or isn't here.
fn lacks<'a>(
    module: &'a Manifest,
    here: &'a HashMap<String, Here>,
) -> impl Iterator<Item = &'a Uses> {
    let needs = module.uses.iter().filter(|u| !u.optional);
    needs.filter(|u| !here.get(&u.id).is_some_and(|h| h.will_do(u)))
}

impl Modules {
    /// Start the modules that came with the app and those that were added.
    pub(super) fn launch_added(&self) {
        for (m, at) in packages(self.bundled.as_deref()) {
            if !self.is_built_in(&m.id) {
                self.launch(m, Runs::Bundled(at));
            }
        }
        if cfg!(feature = "app-store") {
            return;
        }
        if let Err(e) = self.launch_kept() {
            tracing::error!("the modules that were added: {e}");
        }
    }

    /// Files that the last start left unfinished may be all there before any
    /// module runs.
    pub(super) fn expect_all(&self) {
        let runs = self.built_in.iter().filter(|b| b.runs.is_some());
        let mut all: Vec<_> = runs.map(|b| b.module.about()).collect();
        all.extend(packages(self.bundled.as_deref()).map(|(m, _)| m));
        let place = &self.shared.place;
        if !cfg!(feature = "app-store") {
            let kept = place.all().unwrap_or_default().into_values();
            let kept = kept.filter(|k| !k.gone).filter_map(|k| k.package);
            all.extend(kept.filter_map(|package| about(&place.dir.join(package))));
        }
        for m in all {
            self.expect(&m, place.of(&m.id).ok().as_ref());
        }
    }

    fn launch_kept(&self) -> Result<()> {
        let place = &self.shared.place;
        let tidied = |did: Result<()>| {
            did.unwrap_or_else(|e| tracing::warn!("leftovers of modules: {e}"));
        };
        tidied(place.start());
        let all = place.all()?.into_iter().filter(|(_, k)| !k.gone);
        let added = all.filter_map(|(id, k)| Some((id, place.dir.join(k.package?))));
        for (id, at) in added.collect::<Vec<_>>() {
            if self.is_built_in(&id) {
                // It was added when the app didn't have it yet, and gives way.
                place.change(|all| _ = all.insert(id, Kept::default()))?;
                continue;
            }
            // If that's gone or broken, the user sees it and can remove it.
            let about = about(&at).filter(|m| m.id == id);
            let about = about.or_else(|| only_named(&id));
            if let Some(m) = about {
                self.launch(m, Runs::Added(at));
            }
        }
        tidied(place.tidy());
        Ok(())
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
        let running = all.values().filter(|p| p.gets.is_some());
        let running = running.map(|p| (p.manifest.clone(), !matches!(p.runs, Runs::Added(_))));
        let all = quiet.chain(running).map(|(m, built_in)| {
            let version = m.version;
            (m.id, Here { version, built_in })
        });
        all.collect()
    }

    /// What installing this means.
    fn offered(&self, new: &New) -> Result<Offered> {
        let id = &new.manifest.id;
        let place = &self.shared.place;
        let had = place.of(id)?.for_one_from(&new.link);
        let running = self.running(id).ok();
        let mut asks = had.asks(&new.manifest);
        if had.from.is_none() && (running.is_some() || place.data(id).exists()) {
            asks.push(TAKES_OVER.into());
        }
        Ok(Offered {
            manifest: new.manifest.clone(),
            from: new.from.clone(),
            installed: running.map(|(m, _)| m.version),
            asks,
        })
    }

    pub(super) async fn fetch(&self, from: String) -> Result<Offer> {
        let mut fetched = self.fetched.lock().await;
        fetched.1 = None;
        let all = self.gather(from, None, ".new").await?;
        let with_offer = |new: New| Ok((new.clone(), self.offered(&new)?));
        let all: Vec<_> = all.into_iter().map(with_offer).collect::<Result<_>>()?;
        let mut offered = all.iter().map(|(_, offered)| offered.clone());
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

    /// See [`gather`]. They're put into the folder `to` of [`Place`].
    async fn gather(&self, from: String, tag: Option<String>, to: &str) -> Result<Vec<New>> {
        let (place, folder, here) = (self.shared.place.clone(), to.to_string(), self.here());
        let got = blocking(move || {
            // One that's gone must be before it can come again: it would have
            // what the first one was allowed, and what that has stored.
            place.tidy()?;
            place.clear(&folder)?;
            let got = gather(&from, tag, &place, &place.dir.join(&folder), &here);
            if got.is_err() {
                place.clear(&folder)?;
            }
            got.map_err(IpcError::Protocol)
        });
        let got = got.await?;
        if let Err(e) = self.none_in_a_circle(&got) {
            self.shared.place.clear(to)?;
            return Err(e);
        }
        Ok(got)
    }

    /// The user said yes to what they were shown.
    pub(super) async fn install(&self, token: u64) -> Result<()> {
        let mut fetched = self.fetched.lock().await;
        let new = fetched.1.take_if(|f| f.token == token);
        let again = |what| IpcError::InvalidParams(format!("{what} since. Try again."));
        let new = new.ok_or_else(|| again("Another module was fetched"))?.all;
        let mut put = Ok(());
        for (new, shown) in &new {
            if self.offered(new)? != *shown {
                put = Err(again("Your modules have changed"));
            }
        }
        if put.is_ok() {
            put = self
                .put_in_place(new.into_iter().map(|n| n.0).collect())
                .await;
        }
        let _ = self.shared.place.clear(".new");
        put
    }

    /// Install packages, or replace what's there, those others need first: all
    /// of them or none. That's called with `fetched` held.
    async fn put_in_place(&self, all: Vec<New>) -> Result<()> {
        let mut here = self.here();
        here.extend(all.iter().map(|new| {
            let version = new.manifest.version.clone();
            let built_in = false;
            (new.manifest.id.clone(), Here { version, built_in })
        }));
        self.none_in_a_circle(&all)?;
        for New { manifest, .. } in &all {
            self.idle(manifest)?;
            self.suits_others(manifest, &all)?;
            if let Some(u) = lacks(manifest, &here).next() {
                let why = format!("{} needs the module {:?}.", manifest.name, u.id);
                return Err(IpcError::InvalidParams(why));
            }
            if self.helper_is_busy(&manifest.id) {
                let why = format!("{}'s helper is being set up.", manifest.name);
                return Err(IpcError::Protocol(why));
            }
        }
        let (place, people) = (self.shared.place.clone(), self.shared.people.clone());
        let put = blocking(move || {
            // Whom the user knew through another maker's isn't who that one says.
            for new in &all {
                let id = &new.manifest.id;
                if !place.of(id)?.is_from(&new.link) {
                    people.forget_all_of(id)?;
                }
            }
            let mut put = Vec::new();
            for new in all.into_iter().rev() {
                put.push((place.put(&new.manifest.id, &new.at)?, new));
            }
            place.change(|kept| {
                for (name, new) in &put {
                    let kept = kept.entry(new.manifest.id.clone()).or_default();
                    let mut choice = std::mem::take(&mut kept.choice).for_one_from(&new.link);
                    choice.allow(&new.manifest);
                    *kept = Kept {
                        package: Some(name.clone()),
                        gone: false,
                        choice: Choice {
                            from: new.link.clone(),
                            tag: new.tag.clone(),
                            checked: now(),
                            newer: None,
                            ..choice
                        },
                    };
                }
                look_again(kept);
            })?;
            Ok(put)
        });
        let put = put.await;
        for (name, New { manifest, .. }) in put.iter().flatten() {
            self.halt(&manifest.id).await;
            tracing::info!(
                module = manifest.id,
                version = manifest.version,
                "starting module"
            );
            let at = self.shared.place.dir.join(name);
            self.launch(manifest.clone(), Runs::Added(at));
        }
        // The old ones, or the new ones if that didn't work.
        let place = self.shared.place.clone();
        if let Err(e) = blocking(move || place.tidy()).await {
            tracing::warn!("leftovers of modules: {e}");
        }
        put.map(drop)
    }

    /// Modules that need each other could never be removed.
    fn none_in_a_circle(&self, new: &[New]) -> Result<()> {
        let there = self.all.lock().unwrap();
        let mut all: HashMap<&str, &Manifest> = HashMap::new();
        all.extend(there.values().map(|p| (&*p.manifest.id, &p.manifest)));
        all.extend(new.iter().map(|n| (&*n.manifest.id, &n.manifest)));
        for New { manifest, .. } in new {
            let needs = |id: &str| all.get(id).into_iter().flat_map(|m| &m.uses);
            let mut todo: Vec<&str> = vec![&manifest.id];
            let mut seen = HashSet::new();
            while let Some(id) = todo.pop() {
                for u in needs(id).filter(|u| !u.optional) {
                    if u.id == manifest.id {
                        let by = all[id].name.as_str();
                        let why = format!("{} and {by} need each other.", manifest.name);
                        return Err(IpcError::InvalidParams(why));
                    }
                    if seen.insert(&u.id) {
                        todo.push(&u.id);
                    }
                }
            }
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
        let about = self.unneeded(id)?;
        let service = about.service.as_ref();
        if !leave_helper && service.is_some_and(|s| s.socket.exists()) {
            self.set_helper(id, false, true)?;
            return Ok(false);
        }
        self.take_out(id).await?;
        Ok(true)
    }

    /// A module that was added and that no other one needs: an error says why
    /// it can't be removed.
    fn unneeded(&self, id: &str) -> Result<Manifest> {
        let (about, runs) = self.running(id)?;
        if !matches!(runs, Runs::Added(_)) {
            let why = format!("{} is part of FileShare.", about.name);
            return Err(IpcError::InvalidParams(why));
        }
        let all = self.all.lock().unwrap();
        let needs = |m: &Manifest| m.uses.iter().any(|u| u.id == id && !u.optional);
        let by = all.values().map(|p| &p.manifest).find(|m| needs(m));
        match by {
            Some(by) => Err(IpcError::InvalidParams(format!(
                "{} needs {}. Remove that first.",
                by.name, about.name
            ))),
            None => Ok(about),
        }
    }

    pub(super) async fn take_out(&self, id: &str) -> Result<()> {
        let _busy = self.fetched.lock().await;
        self.unneeded(id)?;
        let place = self.shared.place.clone();
        place.change(|all| {
            all.entry(id.into()).or_default().gone = true;
            look_again(all);
        })?;
        self.halt(id).await;
        self.shared.changers.expect(id, false);
        self.shared.forget(id);
        blocking(move || place.tidy()).await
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
                    // The clock may have been ahead the last time.
                    let checked = c.checked.min(now());
                    c.from.is_some() && checked + every < now()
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
        let updated = self.update_with(id).await;
        let _ = self.shared.place.clear(".update");
        updated
    }

    async fn update_with(&self, id: &str) -> Result<()> {
        let (manifest, _) = self.running(id)?;
        // Also when nothing comes of it, so that it isn't fetched on and on.
        let Choice { from, tag, .. } = self.chose(id, |c| c.checked = now())?;
        let from = from.ok_or_else(|| {
            let why = format!("{} wasn't added from the internet.", manifest.name);
            IpcError::InvalidParams(why)
        })?;
        let all = self.gather(from, tag, ".update").await?;
        let Some(new) = all.first() else {
            return Ok(());
        };
        let (tag, version) = (new.tag.clone(), new.manifest.version.clone());
        let newer = older(&manifest.version, &version).then_some(version);
        let mut by_itself = newer.is_some();
        for new in &all {
            let offered = self.offered(new)?;
            let newer = offered.installed;
            let newer = newer.is_some_and(|v| older(&v, &new.manifest.version));
            by_itself &= newer && offered.asks.is_empty();
        }
        if !by_itself {
            self.chose(id, |c| (c.tag, c.newer) = (tag, newer))?;
            return Ok(());
        }
        let put = self.put_in_place(all).await;
        if put.is_err() {
            // It's tried again, but the user should know.
            self.chose(id, |c| c.newer = newer)?;
        }
        put
    }
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs())
}

/// Get a package, which comes first, and those of the modules it needs that
/// aren't `here`. None if it's still the one `tag` is of.
fn gather(
    from: &str,
    mut tag: Option<String>,
    place: &Place,
    to: &Path,
    here: &HashMap<String, Here>,
) -> std::result::Result<Vec<New>, String> {
    let until = Instant::now() + FETCH_WITHIN;
    let mut left = MAX_UNPACKED;
    let bad = |e: io::Error| format!("The package can't be unpacked: {e}");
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
        let Some(got) = place.open(&from, tag.take(), until)? else {
            return Ok(all);
        };
        let at = to.join(all.len().to_string());
        std::fs::create_dir_all(&at).map_err(bad)?;
        let manifest = unpack(got.package, &at, &mut left)?;
        sync(&at).map_err(bad)?;
        will_do(&manifest)?;
        if here.get(&manifest.id).is_some_and(|h| h.built_in) {
            return Err(format!(
                "{} is built into FileShare already.",
                manifest.name
            ));
        }
        for u in lacks(&manifest, here) {
            let by = &manifest.name;
            if here.get(&u.id).is_some_and(|h| h.built_in) {
                return Err(format!("{by} needs a newer FileShare."));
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
    let mut about = serde_json::to_value(only_named(said.get("id")?.as_str()?)?).ok()?;
    for (what, is) in said {
        let mut more = about.clone();
        more[what] = is;
        if Manifest::deserialize(&more).is_ok() {
            about = more;
        }
    }
    serde_json::from_value(about).ok()
}

/// A module of which nothing else is known.
fn only_named(id: &str) -> Option<Manifest> {
    let about = serde_json::json!({
        "id": id, "name": id, "type": "service", "version": "", "interface": INTERFACE,
    });
    serde_json::from_value(about).ok()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let done = tokio::task::spawn_blocking(work).await;
    done.map_err(|e| IpcError::Protocol(e.to_string()))?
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
    if m.name.trim().is_empty() || shown.flat_map(|s| s.chars()).any(hidden) {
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
        if !service.is_its_own() {
            let why = "module.json: a service listens on /run/fileshare-NAME.sock";
            return Err(why.into());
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

pub struct Got {
    /// Where it really comes from.
    pub from: String,
    pub link: Option<String>,
    pub tag: Option<String>,
    pub package: Box<dyn Read>,
}

/// The package. None if it's still the one `tag` is of.
pub fn open(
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
/// none outside it, and no more than what's `left`.
fn unpack(package: impl Read, to: &Path, left: &mut u64) -> std::result::Result<Manifest, String> {
    let bad = |e: io::Error| format!("The package can't be read: {e}");
    // Everything counts, also what's only about the files.
    let mut all = flate2::read::GzDecoder::new(package).take(*left);
    let mut files = tar::Archive::new(&mut all);
    let mut count = 0;
    let unpacked = files.entries().map_err(bad).and_then(|mut entries| {
        entries.try_for_each(|entry| {
            let mut entry = entry.map_err(bad)?;
            let kind = entry.header().entry_type();
            // Folders are made for what's in them. As the package has them,
            // nobody might be allowed to delete that again.
            if kind.is_pax_global_extensions() || kind.is_dir() {
                return Ok(());
            }
            count += 1;
            if count > MAX_FILES {
                return Err("The package has too many files.".into());
            }
            let path = entry.path().map_err(bad)?.display().to_string();
            if !kind.is_file() {
                return Err(format!("The package has a link or device in it: {path}"));
            }
            match entry.unpack_in(to).map_err(bad)? {
                true => Ok(()),
                false => Err(format!("The package reaches outside its folder: {path}")),
            }
        })
    });
    *left = all.limit();
    if *left == 0 {
        return Err("The package is too big.".into());
    }
    unpacked?;
    manifest(to)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(files: &[(&str, &str)]) -> Vec<u8> {
        let files = files.iter().map(|&(n, t)| (tar::EntryType::Regular, n, t));
        packed(files)
    }

    fn packed<'a>(files: impl IntoIterator<Item = (tar::EntryType, &'a str, &'a str)>) -> Vec<u8> {
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (kind, name, text) in files {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(kind);
            // What a link leads to is said in its header.
            let text = match kind {
                tar::EntryType::Regular => text,
                _ => {
                    h.set_link_name(text).unwrap();
                    ""
                }
            };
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
        "needs":["administrator"],"service":{"setup":"bin/setup","socket":"/run/fileshare-echo.sock"}}"#;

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
        assert_eq!(
            unpack(&good[..], &at, &mut MAX_UNPACKED.clone())
                .unwrap()
                .id,
            "echo"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = at.join("bin/setup").metadata().unwrap().permissions();
            assert_eq!(mode.mode() & 0o7111, 0o111, "runs, but not as someone else");
        }
        let refused = |what: &str, package: &[u8], most: u64, why: &str| {
            let said = unpack(package, &to(what), &mut { most }).unwrap_err();
            assert!(said.contains(why), "{what}: {said}");
            assert!(!dir.path().join("out").exists(), "{what}");
        };
        let rest = [("module.json", JSON), ("module.wasm", "x")];
        let and = |first| package(&[&[first], &rest[..]].concat());
        refused("up", &and(("../out", "x")), MAX_UNPACKED, "outside");
        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Char,
            tar::EntryType::Block,
            tar::EntryType::Fifo,
        ] {
            // Something written through it would be next to its folder.
            let rest = rest.map(|(n, t)| (tar::EntryType::Regular, n, t));
            let through = (tar::EntryType::Regular, "way/out", "x");
            let all = [(kind, "way", ".."), through].into_iter().chain(rest);
            refused(
                &format!("{kind:?}"),
                &packed(all),
                MAX_UNPACKED,
                "link or device",
            );
        }
        let names: Vec<_> = (0..=MAX_FILES).map(|n| n.to_string()).collect();
        let many: Vec<_> = names.iter().map(|n| (&**n, "")).chain(rest).collect();
        refused("many", &package(&many), MAX_UNPACKED, "too many files");
        let large = "x".repeat(100_000);
        refused("large", &and(("large", &large)), 50_000, "too big");
        let missing = package(&[("module.json", JSON)]);
        assert!(unpack(&missing[..], &to("missing"), &mut MAX_UNPACKED.clone()).is_err());
        // It's what's changed below that is refused.
        for json in [JSON, ROOT] {
            let good = package(&[
                ("module.json", json),
                ("module.wasm", "x"),
                ("bin/setup", "x"),
            ]);
            unpack(
                &good[..],
                &to(&json.len().to_string()),
                &mut MAX_UNPACKED.clone(),
            )
            .unwrap();
        }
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
            assert!(
                unpack(&p[..], &to(&i.to_string()), &mut MAX_UNPACKED.clone()).is_err(),
                "{json}"
            );
        }
        // Folders nobody may change, as some systems have them.
        let folder = |name: &str, mode| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_path(name).unwrap();
            h.set_size(0);
            h.set_mode(mode);
            h.set_cksum();
            h.as_bytes().to_vec()
        };
        for mode in [0o555, 0] {
            let mut tar = folder("bin/", mode);
            let mut rest = Vec::new();
            flate2::read::GzDecoder::new(&good[..])
                .read_to_end(&mut rest)
                .unwrap();
            tar.extend(rest);
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            io::Write::write_all(&mut gz, &tar).unwrap();
            let at = to(&format!("mode {mode}"));
            unpack(&gz.finish().unwrap()[..], &at, &mut MAX_UNPACKED.clone()).unwrap();
            std::fs::remove_dir_all(at).unwrap();
        }
        assert!(unpack(
            &b"not a package"[..],
            &to("junk"),
            &mut MAX_UNPACKED.clone()
        )
        .is_err());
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
