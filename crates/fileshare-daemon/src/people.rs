//! What the user decided about people, whatever network reaches them: which of
//! the ways to reach someone lead to the same person, and whose files are taken
//! without asking.
//!
//! A way is what `send` takes as `to`: a device's key, or what a module calls
//! someone (`module::Person::to`).

use crate::{config::DaemonConfig, module::BackendSlot};
use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, Node, Trust},
    manifest::{name_mark, seen_name},
    store::write_atomic,
    PeerId,
};
use fileshare_ipc::{
    codes,
    embedded::Who,
    module::Person,
    protocol::{Known, PeersUpdateParams, Way},
    Backend, IpcError, MethodHandler, Result,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock, RwLock, Weak,
    },
    time::Duration,
};
use tokio::sync::{
    broadcast::{self, error::TryRecvError},
    watch,
};

/// Longer ones aren't anyone's.
const LONGEST: usize = 1024;

/// All ways to one person: the first is the one to use.
type Ways = Vec<String>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    /// Whom the user put together or apart. One with a single way isn't who a
    /// module says.
    people: Vec<Ways>,
    /// Modules' contacts whose files are taken without asking, or never. The
    /// same for devices is in their `PeerEntry`.
    accept: BTreeMap<String, bool>,
}

/// One way to someone who can be sent to now.
#[derive(Clone, Default)]
struct Contact {
    way: String,
    name: Option<String>,
    /// The user gave them that name.
    nickname: bool,
    /// The devices that are theirs too, a module says.
    devices: Vec<String>,
    /// It's sure that it's them: a device that was checked, or a module's
    /// contact, if the user lets that module take files.
    sure: bool,
    /// A device that isn't a stranger.
    known: bool,
    /// Take their files without asking, or never, the user said.
    accept: Option<bool>,
}

/// Those who know whom modules reach.
#[async_trait]
pub trait Networks: Send + Sync {
    /// The user's contacts there, and whether their files may be taken for it.
    /// `wait` for those that are starting.
    async fn contacts(&self, wait: bool) -> Vec<(Person, bool)>;
}

pub struct People {
    at: PathBuf,
    saved: Mutex<Saved>,
    /// As it was last, and which of those who asked found that.
    now: Mutex<(u64, Vec<Known>)>,
    asked: AtomicU64,
    /// Held by whoever is looking what has changed.
    looks: tokio::sync::Mutex<()>,
    /// What's happened since then.
    told: Mutex<Option<broadcast::Receiver<Event>>>,
    /// Who tells the user's apps when it changes.
    node: Mutex<Option<Node>>,
    cfg: Arc<RwLock<DaemonConfig>>,
    backend: BackendSlot,
    modules: OnceLock<Weak<dyn Networks>>,
    /// What was saved can't be read any more.
    pub lost: bool,
}

impl People {
    /// Those in the FileShare whose files are in `state_dir`. If that's lost,
    /// so is whom the user wants to be asked about: they are about everyone.
    pub fn open(state_dir: &Path, cfg: Arc<RwLock<DaemonConfig>>, backend: BackendSlot) -> Self {
        let at = state_dir.join("people.json");
        let saved = std::fs::read(&at).and_then(|b| Ok(serde_json::from_slice(&b)?));
        let mut lost = false;
        let saved = saved.unwrap_or_else(|e| {
            if e.kind() != std::io::ErrorKind::NotFound {
                lost = true;
                let kept = at.with_extension("json.damaged");
                tracing::warn!("who's who can't be read ({e}), see {}", kept.display());
                if let Err(e) = std::fs::rename(&at, &kept) {
                    tracing::warn!("nor moved there: {e}");
                }
                cfg.write().unwrap().node.accept_from_contacts = false;
            }
            Saved::default()
        });
        Self {
            at,
            saved: Mutex::new(saved),
            now: Mutex::default(),
            asked: AtomicU64::new(1),
            looks: tokio::sync::Mutex::default(),
            told: Mutex::default(),
            node: Mutex::default(),
            cfg,
            backend,
            modules: OnceLock::new(),
            lost,
        }
    }

    pub fn ask(&self, modules: Weak<dyn Networks>) {
        let _ = self.modules.set(modules);
    }

    /// Until it ends: one of the user's identities tells who asks for names that
    /// they've changed.
    pub async fn run(self: Arc<Self>, node: Node, mut shut: watch::Receiver<bool>) {
        self.node.lock().unwrap().get_or_insert(node);
        let _ = shut.changed().await;
        *self.node.lock().unwrap() = None;
    }

    fn change<T>(&self, change: impl FnOnce(&mut Saved) -> T) -> Result<T> {
        let mut saved = self.saved.lock().unwrap();
        let mut new = saved.clone();
        let done = change(&mut new);
        if new != *saved {
            write_atomic(&self.at, &serde_json::to_vec_pretty(&new)?)?;
            *saved = new;
        }
        Ok(done)
    }

    /// Nobody of this module's: another one is called the same by now.
    pub fn forget_all_of(&self, module: &str) -> Result<()> {
        let its = format!("{module}://");
        self.change(|all| all.forget(|way| way.starts_with(&its)))
    }

    fn backend(&self) -> Result<Arc<dyn Backend>> {
        let there = self.backend.get().and_then(|b| b.upgrade());
        there.ok_or(IpcError::Closed)
    }

    async fn contacts(&self, wait: bool) -> Result<Vec<Contact>> {
        let modules = self.modules.get().and_then(Weak::upgrade);
        let people = async {
            match modules {
                Some(all) => all.contacts(wait).await,
                None => Vec::new(),
            }
        };
        // They may be asked for a while: what's true of devices is so after it.
        let people = people.await;
        let devices = self.backend()?.peers_list().await?;
        let saved = self.saved.lock().unwrap();
        let people = people.into_iter().map(|(p, sure)| Contact {
            accept: saved.accept.get(&p.to).copied(),
            devices: p.peers.iter().map(PeerId::to_string).collect(),
            way: p.to,
            name: Some(p.name),
            sure,
            ..Contact::default()
        });
        let devices = devices.into_iter().filter(|p| !p.blocked);
        let devices = devices.filter_map(|p| {
            Some(Contact {
                way: p.peer?.to_string(),
                known: !p.is_stranger(),
                // Strangers call themselves what they like.
                name: p.name.clone().filter(|_| !p.is_stranger()),
                nickname: p.nickname,
                devices: Vec::new(),
                sure: p.verified,
                accept: match (p.asks, p.auto_accept) {
                    (true, _) => Some(false),
                    (_, on) => on.then_some(true),
                },
            })
        });
        Ok(people.chain(devices).collect())
    }

    /// Everyone who can be sent to.
    pub async fn everyone(&self, wait: bool) -> Result<Vec<Known>> {
        let nth = self.asked.fetch_add(1, Ordering::Relaxed);
        let contacts = self.contacts(wait).await?;
        let all = self.cfg.read().unwrap().node.accept_from_contacts;
        let known = self.saved.lock().unwrap().known(&contacts, all);
        // Who asked later may have been faster.
        let mut now = self.now.lock().unwrap();
        if now.0 < nth {
            *now = (nth, known.clone());
        }
        Ok(known)
    }

    /// Whether files from there, a device's key or a module's address, are taken
    /// without asking: if at this moment the user is told so.
    pub async fn takes(&self, at: &str) -> bool {
        // What waited for this device comes while it's still starting.
        let starting = async {
            while self.backend().is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_secs(30), starting).await;
        let all = self.everyone(true).await.unwrap_or_default();
        Known::taken(&all, at)
    }
}

impl People {
    /// Take the files of whoever `of` leads to without asking, or never. That's
    /// for all ways to them, or they'd be asked about after all.
    async fn accept(&self, of: String, accept: bool) -> Result<()> {
        let contacts = self.contacts(false).await?;
        let mut all = self.saved.lock().unwrap().everyone(&contacts).into_iter();
        let ways = all.find(|p| p.contains(&of)).unwrap_or(vec![of]);
        let (modules, devices): (Vec<_>, Vec<_>) =
            ways.into_iter().partition(|w| w.contains("://"));
        self.change(|all| all.accept.extend(modules.into_iter().map(|w| (w, accept))))?;
        for device in contacts.iter().filter(|c| devices.contains(&c.way)) {
            // Nothing's taken from one that wasn't checked for its own sake, so
            // there may be nothing to say about it.
            let itself = (device.sure || !accept).then_some(accept);
            if itself.is_none() && device.accept != Some(false) {
                continue;
            }
            let p = PeersUpdateParams {
                auto_accept: itself,
                asks: Some(!accept),
                ..PeersUpdateParams::of(device.way.parse()?)
            };
            self.backend()?.peers_update(p).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Trust for People {
    async fn takes(&self, peer: &PeerId) -> bool {
        People::takes(self, &peer.to_string()).await
    }
}

#[async_trait]
impl Who for People {
    fn name(&self, at: &str, calls: Option<&str>) -> Option<String> {
        let now = &self.now.lock().unwrap().1;
        let known = Known::at(now, at).and_then(|(they, _)| they.name.clone());
        known.or_else(|| {
            let (peer, name) = (at.parse().ok()?, calls?);
            let seen = seen_name(name);
            let mut names = now
                .iter()
                .filter_map(|p| p.plain.as_ref().or(p.name.as_ref()));
            let taken = names.any(|n| seen_name(n).iter().any(|n| seen.contains(n)));
            taken.then(|| format!("{name}{}", name_mark(&peer)))
        })
    }

    async fn look_again(&self) {
        // What it's told is told once: others wait for what comes of it.
        let _one = self.looks.lock().await;
        let Ok(backend) = self.backend() else {
            return;
        };
        let new = self.told.lock().unwrap().is_none();
        if new {
            let told = backend.subscribe().await.ok();
            *self.told.lock().unwrap() = told;
        }
        let changed = {
            let mut told = self.told.lock().unwrap();
            let mut some = new;
            loop {
                match told.as_mut().map(|told| told.try_recv()) {
                    Some(Ok(e)) => some |= matches!(e, Event::PeerUpdated { .. } | Event::Missed),
                    Some(Err(TryRecvError::Lagged(_))) => some = true,
                    _ => break some,
                }
            }
        };
        if changed {
            let _ = self.everyone(false).await;
        }
    }

    async fn way_to(&self, name: &str) -> Result<Option<String>> {
        let all = self.everyone(false).await?;
        match Known::called(&all, name)[..] {
            [] => Ok(None),
            [one] => Ok(Some(one.to.clone())),
            ref found => {
                let ways: Vec<_> = found.iter().map(|w| w.to.as_str()).collect();
                Err(IpcError::InvalidParams(format!(
                    "{name:?} may be any of these: {}",
                    ways.join(", ")
                )))
            }
        }
    }

    fn forget(&self, way: &str) -> Result<()> {
        self.change(|all| all.forget(|w| w == way))
    }
}

impl Saved {
    /// Everyone: as the user has it, and else as the modules say.
    fn everyone(&self, contacts: &[Contact]) -> Vec<Ways> {
        let there = contacts.iter().map(|c| (c.way.as_str(), c.known));
        let there: HashMap<_, _> = there.collect();
        let mut all = self.people.clone();
        let mut whose = HashMap::new();
        for (n, ways) in self.people.iter().enumerate() {
            whose.extend(ways.iter().map(|w| (w.as_str(), n)));
        }
        for c in contacts {
            let devices = c.devices.iter().filter(|d| there.contains_key(d.as_str()));
            let pairs = devices.flat_map(|d| [(&c.way, d), (d, &c.way)]);
            // Each belongs to whoever the other one does, if it's nobody's yet.
            for (way, other) in pairs.chain([(&c.way, &c.way)]) {
                if whose.contains_key(way.as_str()) {
                    continue;
                }
                let they = whose.get(other.as_str()).copied().unwrap_or(all.len());
                if they == all.len() {
                    all.push(Vec::new());
                }
                all[they].push(way.clone());
                whose.insert(way, they);
            }
        }
        // Whatever a module says, files go where they did for a known device.
        for ways in &mut all[self.people.len()..] {
            ways.sort_by_key(|w| there.get(w.as_str()) != Some(&true));
        }
        all
    }

    /// What the user is told about everyone. With `all`, files are taken from
    /// those too of whom nothing was said.
    ///
    /// They're taken from a way that's `sure`, of someone who `accepts`: from
    /// nobody by a way that wasn't checked, unless it's a device that a contact
    /// of the same person names and nobody's else who is to be asked about, and
    /// from nobody at all when the user said no to any way to them.
    fn known(&self, contacts: &[Contact], all: bool) -> Vec<Known> {
        let of: HashMap<_, _> = contacts.iter().map(|c| (c.way.as_str(), c)).collect();
        let people = self.everyone(contacts);
        // A no counts even when the module that has them is away.
        let no = |w: &String| match of.get(w.as_str()) {
            Some(c) => c.accept == Some(false),
            None => self.accept.get(w) == Some(&false),
        };
        let people = people.iter().map(|ways| {
            let there = ways.iter().filter_map(|w| of.get(w.as_str()).copied());
            (there.collect::<Vec<&Contact>>(), ways.iter().any(no))
        });
        let people: Vec<_> = people.filter(|(they, _)| !they.is_empty()).collect();
        // Who has a contact that a device belongs to.
        let mut theirs = HashMap::<&str, Vec<usize>>::new();
        for (n, (they, _)) in people.iter().enumerate() {
            let devices = they.iter().filter(|c| c.sure).flat_map(|c| &c.devices);
            devices.for_each(|d| theirs.entry(d.as_str()).or_default().push(n));
        }
        let names = names(people.iter().map(|(they, _)| &they[..]));
        let told = |(n, (they, no)): (usize, &(Vec<&Contact>, bool))| {
            let way = |c: &&Contact| {
                let of = theirs.get(c.way.as_str()).map_or(&[][..], |of| of);
                let mut others = of.iter().filter(|o| **o != n);
                Way {
                    to: c.way.clone(),
                    name: c.name.clone(),
                    sure: c.sure || of.contains(&n) && !others.any(|o| people[*o].1),
                }
            };
            let (name, plain) = names.get(&n).cloned().unzip();
            Known {
                name,
                plain: plain.flatten(),
                accepts: !no && (all || they.iter().any(|c| c.accept == Some(true))),
                ways: they.iter().map(way).collect(),
            }
        };
        people.iter().enumerate().map(told).collect()
    }

    /// `ways` lead to one person, and so does whatever leads to the same as any
    /// of them. The first is the one to use.
    fn join(&mut self, contacts: &[Contact], mut ways: Ways) {
        for they in self.everyone(contacts) {
            if they.iter().any(|w| ways.contains(w)) {
                ways.extend(they);
            }
        }
        let mut once = HashSet::new();
        ways.retain(|w| once.insert(w.clone()));
        self.put(vec![ways]);
    }

    /// `way` leads to someone else than what led to the same one.
    fn split(&mut self, contacts: &[Contact], way: &str) {
        let mut all = self.everyone(contacts).into_iter();
        if let Some(they) = all.find(|p| p.iter().any(|w| w == way)) {
            let apart = they.into_iter().partition(|w| w == way);
            self.put(vec![apart.0, apart.1]);
        }
    }

    fn put(&mut self, people: Vec<Ways>) {
        let new = |p: &Ways| !p.iter().any(|w| people.iter().flatten().any(|n| n == w));
        self.people.retain(new);
        self.people
            .extend(people.into_iter().filter(|p| !p.is_empty()));
    }

    /// As if nothing had been said about these.
    fn forget(&mut self, which: impl Fn(&str) -> bool) {
        self.accept.retain(|way, _| !which(way));
        self.people.retain_mut(|ways| {
            let before = ways.len();
            ways.retain(|w| !which(w));
            // Nobody said that the last one left is someone else.
            ways.len() > 1 || ways.len() == before
        });
    }
}

/// What each goes by, whichever way is used: the name the user gave them, or else
/// that of an account rather than a device's. Someone with several devices of one
/// name isn't told apart from themselves, but from everyone it's surer of: then
/// it's also said what they'd go by otherwise.
fn names<'a>(
    all: impl Iterator<Item = &'a [&'a Contact]> + Clone,
) -> HashMap<usize, (String, Option<String>)> {
    let called = |they: &[&Contact]| {
        let named = they.iter().filter(|c| c.name.is_some());
        let first = |c: &&&Contact| (!c.nickname, !c.way.contains("://"), c.way.clone());
        let one = named.min_by_key(first)?;
        let name = one.name.as_deref()?;
        let mark = one.way.parse().map(|p| name_mark(&p)).unwrap_or_default();
        let name = name.strip_suffix(&mark).filter(|_| !one.nickname);
        let name = name.or(one.name.as_deref())?;
        let sure = they.iter().map(|c| (c.nickname, c.sure)).max()?;
        Some((name.to_string(), sure))
    };
    let called = all.clone().map(called).enumerate();
    let called: Vec<_> = called.filter_map(|(n, c)| Some((n, c?))).collect();
    let mut same = HashMap::<_, Vec<_>>::new();
    for (n, (name, sure)) in &called {
        for seen in seen_name(name) {
            same.entry(seen).or_default().push((*n, *sure));
        }
    }
    let marks: Vec<_> = all
        .map(|they| {
            they.iter()
                .find_map(|c| Some(name_mark(&c.way.parse().ok()?)))
        })
        .collect();
    let shown = called.into_iter().map(|(n, (name, sure))| {
        let mut alike = seen_name(&name).into_iter().flat_map(|s| &same[&s]);
        let taken = alike.any(|(m, s)| *m != n && *s >= sure);
        let mark = marks[n].as_deref().filter(|_| taken && !sure.0);
        let marked = mark.map(|mark| name.clone() + mark);
        match marked {
            Some(marked) => (n, (marked, Some(name))),
            None => (n, (name, None)),
        }
    });
    shown.collect()
}

pub(crate) fn way(way: &str) -> Result<String> {
    let way = way.trim();
    let known = way.parse::<PeerId>().is_ok() || way.contains("://");
    match known && way.len() <= LONGEST {
        true => Ok(way.into()),
        false => Err(IpcError::InvalidParams(format!(
            "{way:?} is neither a device nor anyone a module reaches"
        ))),
    }
}

#[derive(Deserialize)]
struct Join {
    ways: Ways,
}

#[derive(Deserialize)]
struct Split {
    way: String,
}

#[derive(Deserialize)]
struct Accept {
    way: String,
    accept: bool,
}

fn params<T: DeserializeOwned>(params: Value) -> Result<T> {
    serde_json::from_value(params).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

#[async_trait]
impl MethodHandler for People {
    async fn call(&self, method: &str, p: Value) -> Result<Value> {
        match method {
            "people.list" => return Ok(serde_json::to_value(self.everyone(false).await?)?),
            "people.join" => {
                let ways = params::<Join>(p)?.ways;
                let ways: Ways = ways.iter().map(|w| way(w)).collect::<Result<_>>()?;
                let contacts = self.contacts(false).await?;
                self.change(|all| all.join(&contacts, ways))?;
            }
            "people.split" => {
                let way = way(&params::<Split>(p)?.way)?;
                let contacts = self.contacts(false).await?;
                self.change(|all| all.split(&contacts, &way))?;
            }
            "people.accept" => {
                let Accept { way: of, accept } = params(p)?;
                self.accept(way(&of)?, accept).await?;
            }
            other => {
                return Err(IpcError::Rpc {
                    code: codes::METHOD_NOT_FOUND,
                    message: format!("unknown method {other:?}"),
                })
            }
        }
        let _ = self.everyone(false).await;
        if let Some(node) = &*self.node.lock().unwrap() {
            node.tell(Event::GroupsChanged);
        }
        Ok(true.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn at(dir: &Path) -> People {
        People::open(dir, Arc::default(), Arc::default())
    }

    /// Ideally everyone is one person, whatever the user puts together or apart
    /// and in whatever order, and whichever modules are there meanwhile: all
    /// that's told to be the same is, all that's told not to be isn't, nothing
    /// else changes, and what's gone for a while is back where it was.
    #[test]
    fn everyone_is_who_the_user_says_and_else_who_the_modules_say() {
        let ways = ["x://ann", "y://ann", "phone", "laptop"].map(String::from);
        let links: [[&[usize]; 2]; 5] = [
            [&[], &[]],
            [&[2], &[]],
            [&[2, 3], &[]],
            [&[2], &[3]],
            [&[2], &[2, 3]],
        ];
        // Each: how the contacts are, with some of them away.
        let worlds: Vec<Vec<Contact>> = (links.iter())
            .flat_map(|l| (0..1 << ways.len()).map(move |away: usize| (l, away)))
            .map(|(l, away)| {
                let there = (0..ways.len()).filter(|i| away >> i & 1 == 0);
                let contact = |i: usize| Contact {
                    way: ways[i].clone(),
                    devices: (l.get(i).into_iter().copied().flatten())
                        .map(|d| ways[*d].clone())
                        .collect(),
                    known: i == 2,
                    ..Contact::default()
                };
                there.map(contact).collect()
            })
            .collect();
        let whose = |all: &[Ways], way: &String| {
            let mut they = all.iter().filter(|p| p.contains(way));
            let one = they.next().cloned();
            assert!(they.next().is_none(), "{way} is two people: {all:?}");
            one
        };
        let set = |p: &Ways| p.iter().cloned().collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        let mut next = vec![Vec::<Ways>::new()];
        while let Some(people) = next.pop() {
            if !seen.insert(people.clone()) {
                continue;
            }
            let saved = Saved {
                people,
                ..Saved::default()
            };
            for contacts in &worlds {
                let before = saved.everyone(contacts);
                for c in contacts {
                    assert!(whose(&before, &c.way).is_some());
                }
                // What the user said stays, whatever modules say.
                for p in &saved.people {
                    assert!(before.iter().any(|now| now.starts_with(p)));
                }
                // And a module doesn't change where files go.
                for p in &before[saved.people.len()..] {
                    let device = p.iter().position(|w| *w == ways[2]);
                    let there = contacts.iter().any(|c| c.way == ways[2]);
                    assert!(!there || matches!(device, None | Some(0)), "{p:?}");
                }
                for (a, b) in ways.iter().flat_map(|a| ways.iter().map(move |b| (a, b))) {
                    let mut new = saved.clone();
                    new.join(contacts, vec![a.clone(), b.clone()]);
                    let after = new.everyone(contacts);
                    let they = whose(&after, a).unwrap();
                    assert_eq!(they[0], *a);
                    let mut all = BTreeSet::from([a.clone(), b.clone()]);
                    for was in [a, b].into_iter().flat_map(|w| whose(&before, w)) {
                        all.extend(was);
                    }
                    assert_eq!(set(&they), all);
                    for p in before.iter().filter(|p| set(p).is_disjoint(&all)) {
                        assert!(after.contains(p), "{p:?} isn't any more");
                    }
                    next.push(new.people);
                }
                for way in contacts.iter().map(|c| &c.way) {
                    let mut new = saved.clone();
                    new.split(contacts, way);
                    let after = new.everyone(contacts);
                    assert_eq!(whose(&after, way).unwrap(), std::slice::from_ref(way));
                    let mut was = whose(&before, way).unwrap();
                    was.retain(|w| w != way);
                    for p in before.iter().filter(|p| !p.contains(way)).chain([&was]) {
                        assert!(p.is_empty() || after.contains(p), "{p:?} isn't any more");
                    }
                    next.push(new.people);
                }
            }
        }
        assert!(seen.len() > 100, "{}", seen.len());
    }

    /// Ideally files are taken without asking from exactly those the user said
    /// so of, and only when it's sure that it's them, whoever is the same as
    /// whom and whatever is said, sure and there.
    #[test]
    fn files_are_only_taken_from_whom_the_user_wants_and_when_its_sure() {
        const ANN: usize = 0;
        const BOB: usize = 1;
        const PHONE: usize = 2;
        let ways = ["x://ann", "y://bob", "phone"].map(String::from);
        let who = [None, Some(true), Some(false)];
        // Who's the same, the user says: as it's saved.
        let people: [&[&[usize]]; 7] = [
            &[],
            &[&[ANN], &[PHONE]],
            &[&[PHONE]],
            &[&[ANN, PHONE]],
            &[&[PHONE, BOB]],
            &[&[ANN, BOB]],
            &[&[ANN, BOB, PHONE]],
        ];
        let mut took = 0;
        for n in 0..people.len() * 27 * 8 * 8 * 4 * 2 {
            let mut left = n;
            let mut one = |of: usize| {
                let it = left % of;
                left /= of;
                it
            };
            let people = people[one(people.len())];
            let all = one(2) == 1;
            let names = [one(2) == 1, one(2) == 1];
            let said = [(); 3].map(|()| who[one(3)]);
            let checked = [(); 3].map(|()| one(2) == 1);
            let there = [(); 3].map(|()| one(2) == 1);
            let saved = Saved {
                people: (people.iter())
                    .map(|p| p.iter().map(|w| ways[*w].clone()).collect())
                    .collect(),
                accept: ([ANN, BOB].into_iter())
                    .filter_map(|w| Some((ways[w].clone(), said[w]?)))
                    .collect(),
            };
            let contacts = (0..3).filter(|w| there[*w]).map(|w| Contact {
                way: ways[w].clone(),
                devices: match names.get(w) {
                    Some(true) => vec![ways[PHONE].clone()],
                    _ => Vec::new(),
                },
                sure: checked[w],
                accept: said[w],
                ..Contact::default()
            });
            let contacts: Vec<_> = contacts.collect();
            let known = saved.known(&contacts, all);
            let everyone = saved.everyone(&contacts);
            let same = |a: usize, b: usize| {
                let mut they = everyone.iter();
                a == b || they.any(|p| p.contains(&ways[a]) && p.contains(&ways[b]))
            };
            for w in 0..3 {
                let is = Known::at(&known, &ways[w]);
                assert_eq!(is.is_some(), there[w]);
                let is = is.is_some_and(|(p, way)| p.accepts && way.sure);
                // A device that's gone says nothing any more.
                let no = |o: usize| said[o] == Some(false) && (there[o] || o != PHONE);
                let never = |a: usize| (0..3).any(|o| same(a, o) && no(o));
                let wanted = all || (0..3).any(|o| same(w, o) && there[o] && said[o] == Some(true));
                let names = |c: usize| w == PHONE && there[c] && checked[c] && names[c];
                let vouched = [ANN, BOB].into_iter().any(|c| names(c) && same(c, w))
                    && ![ANN, BOB].into_iter().any(|c| names(c) && never(c));
                let ideal = there[w] && wanted && !never(w) && (checked[w] || vouched);
                assert_eq!(is, ideal, "{}: {saved:?} {known:?} {all}", ways[w]);
                took += usize::from(is);
            }
        }
        assert!(took > 1000);
    }

    #[test]
    fn what_was_said_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let accept = |all: &People, way: &str| {
            let all = all.saved.lock().unwrap();
            all.accept.get(way).copied()
        };
        for on in [true, false] {
            let ways = ["x://ann", "x://bob"].map(String::from);
            let say = |all: &mut Saved| {
                all.accept.insert(ways[0].clone(), on);
                all.join(&[], ways[usize::from(on)..].to_vec());
            };
            at(dir.path()).change(say).unwrap();
            let all = at(dir.path());
            assert!(!all.lost);
            assert_eq!(accept(&all, "x://ann"), Some(on));
            let people = all.saved.lock().unwrap().people.clone();
            assert_eq!(people, [ways[usize::from(on)..].to_vec()]);
        }

        // Another module with the same name is somebody else.
        let all = at(dir.path());
        all.change(|all| all.join(&[], ["x://ann", "phone", "xy://c"].map(String::from).into()))
            .unwrap();
        all.forget_all_of("x").unwrap();
        let left = at(dir.path());
        assert_eq!(accept(&left, "x://ann"), None);
        assert_eq!(left.saved.lock().unwrap().people, [["phone", "xy://c"]]);
        left.forget("phone").unwrap();
        assert!(left.saved.lock().unwrap().people.is_empty());

        // What can't be read isn't written over, and who was to be asked about
        // is: so is everyone.
        let there = dir.path().join("people.json");
        std::fs::write(&there, "{").unwrap();
        let cfg = Arc::<RwLock<DaemonConfig>>::default();
        cfg.write().unwrap().node.accept_from_contacts = true;
        let all = People::open(dir.path(), cfg.clone(), Arc::default());
        assert!(all.lost && !cfg.read().unwrap().node.accept_from_contacts);
        all.change(|all| all.accept.insert("x://ann".into(), true))
            .unwrap();
        let kept = std::fs::read(there.with_extension("json.damaged")).unwrap();
        assert_eq!(kept, b"{");
        assert_eq!(accept(&at(dir.path()), "x://ann"), Some(true));
    }

    /// Two who are called the same, in each way the user can know them: whoever
    /// types that name gets the one it's more sure of, or is asked which. And a
    /// stranger who's called that is never shown as if they were one of them.
    #[test]
    fn a_name_leads_to_nobody_else() {
        let ids = [1, 2].map(|n| fileshare_core::Identity::from_seed([n; 32]).peer_id());
        let kinds = 7;
        let known_as = |n: usize, how: usize| {
            let (peer, module) = (ids[n].to_string(), format!("x://{n}"));
            let name = |n: &str| (how > 0).then(|| n.to_string());
            let device = Contact {
                way: peer.clone(),
                name: name(["Bob", "bob"][n]),
                known: how > 0,
                sure: how == 2,
                nickname: how == 3,
                ..Contact::default()
            };
            let account = Contact {
                way: module,
                sure: how == 5,
                devices: Vec::from_iter((how == 6).then_some(peer)),
                ..device.clone()
            };
            match how {
                0..=3 => vec![device],
                4 | 5 => vec![account],
                _ => {
                    let name = Some("Pixel".into());
                    vec![account, Contact { name, ..device }]
                }
            }
        };
        for (i, j) in (0..kinds).flat_map(|i| (0..kinds).map(move |j| (i, j))) {
            let contacts = [known_as(0, i), known_as(1, j)].concat();
            let known = Saved::default().known(&contacts, false);
            let sure = |how| match how {
                0 => 0,
                2 | 5 => 2,
                3 => 3,
                _ => 1,
            };
            // Typed to the letter, it's only one of them.
            let named = ["Bob", "bob"].map(|name| Known::called(&known, name).len());
            assert_eq!(named, [i, j].map(|how| usize::from(how > 0)), "{known:?}");
            let marked = |n: usize| {
                let to = known_as(n, [i, j][n])[0].way.clone();
                Known::at(&known, &to).unwrap().0.plain.is_some()
            };
            let device = |how| matches!(how, 1 | 2 | 6);
            assert_eq!(
                marked(0),
                device(i) && j > 0 && sure(j) >= sure(i),
                "{i} {j}"
            );
            assert_eq!(
                marked(1),
                device(j) && i > 0 && sure(i) >= sure(j),
                "{i} {j}"
            );

            let dir = tempfile::tempdir().unwrap();
            let all = at(dir.path());
            all.now.lock().unwrap().1 = known;
            let new = fileshare_core::Identity::from_seed([3; 32]).peer_id();
            let shown = all.name(&new.to_string(), Some("BOB"));
            let mark = format!("BOB{}", name_mark(&new));
            assert_eq!(shown, (i + j > 0).then_some(mark), "{i} {j}");
        }

        // Of several with exactly that name, it's nobody unless one was checked.
        for (sure, count) in [([false; 2], 2), ([true; 2], 2), ([true, false], 1)] {
            let contacts = [0, 1].map(|n| Contact {
                way: ids[n].to_string(),
                name: Some("Bob".into()),
                known: true,
                sure: sure[n],
                ..Contact::default()
            });
            let known = Saved::default().known(&contacts, false);
            let found = Known::called(&known, "Bob");
            assert_eq!(found.len(), count, "{known:?}");
            assert!(count > 1 || found[0].to == ids[0].to_string());
            let marked = format!("Bob{}", name_mark(&ids[1]));
            assert_eq!(Known::called(&known, &marked).len(), 1);
        }
    }

    #[test]
    fn a_way_is_a_device_or_someone_a_module_reaches() {
        let device = fileshare_core::Identity::generate().peer_id();
        assert_eq!(way(" x://ann ").unwrap(), "x://ann");
        assert!(way(&device.to_string()).is_ok());
        for no in ["", "ann", &format!("x://{}", "a".repeat(2000))] {
            assert!(matches!(way(no), Err(IpcError::InvalidParams(_))));
        }
    }
}
