//! Modules that come, change and go, in every order, while the power can go
//! out at every step.
//!
//! These are real [`Modules`] in a folder of their own. What's published, what
//! the user does, and when it ends is the test's. [`Views`] are what the user
//! has, and what's said about them here doesn't ask how they come about.

use super::{
    package::{Got, Waiting},
    *,
};
use fileshare_ipc::module::{Uses, INTERFACE};
use std::{
    collections::{BTreeSet, HashSet, VecDeque},
    io,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

// ---------------------------------------------------------------------------
// The disk and the internet
// ---------------------------------------------------------------------------

/// The place of a real disk and the internet.
#[derive(Clone, Default)]
pub struct Fake {
    /// How many steps are left until nothing can be written any more, or just
    /// once. 0 is never.
    left: Arc<AtomicUsize>,
    once: Arc<AtomicBool>,
    /// By link.
    published: Arc<Mutex<BTreeMap<String, Package>>>,
}

const ENDED: usize = usize::MAX;

impl Fake {
    pub fn step(&self) -> Result<()> {
        let then = match self.left.load(Ordering::Relaxed) {
            0 => return Ok(()),
            1 if self.once.load(Ordering::Relaxed) => 0,
            1 | ENDED => ENDED,
            left => {
                self.left.store(left - 1, Ordering::Relaxed);
                return Ok(());
            }
        };
        self.left.store(then, Ordering::Relaxed);
        Err(IpcError::Io(io::Error::other("no more")))
    }

    /// Folders go one file at a time.
    pub fn half_clear(&self, dir: &Path) -> Result<()> {
        if self.left.load(Ordering::Relaxed) == 0 {
            return Ok(());
        }
        let one = std::fs::read_dir(dir).ok().and_then(|mut all| all.next());
        let one = one.and_then(io::Result::ok).map(|e| e.path());
        let Some(one) = one.filter(|one| one.is_file()) else {
            return Ok(());
        };
        std::fs::remove_file(one)?;
        self.step()
    }

    /// `None` if it's a real one, `Some(None)` if it's still what `tag` is of.
    pub fn open(&self, from: &str, tag: &Option<String>) -> Option<Option<Got>> {
        let package = *self.published.lock().unwrap().get(from)?;
        if tag.as_deref() == Some(package.version) {
            return Some(None);
        }
        Some(Some(Got {
            from: from.into(),
            link: Some(from.into()),
            tag: Some(package.version.into()),
            package: Box::new(io::Cursor::new(package.pack())),
        }))
    }
}

/// A module's version, as somebody publishes it.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Package {
    id: &'static str,
    /// Where it really comes from: the module says it here, too.
    from: &'static str,
    version: &'static str,
    needs: &'static [Need],
    /// The other module, from its version on.
    uses: Option<&'static str>,
}

const OURS: &str = "https://ours.example/a.tar.gz";
const B: &str = "https://ours.example/b.tar.gz";

/// The other one, and where it's from.
fn other(id: &str) -> (&'static str, &'static str) {
    match id {
        "aa" => ("bb", B),
        _ => ("aa", OURS),
    }
}

impl Package {
    fn pack(&self) -> Vec<u8> {
        let (id, from) = other(self.id);
        let uses = self.uses.map(|v| Uses {
            id: id.into(),
            from: Some(from.into()),
            version: Some(v.into()),
            optional: false,
        });
        let about = serde_json::json!({
            "id": self.id, "name": self.id, "type": "service", "version": self.version,
            "interface": INTERFACE, "description": self.from, "needs": self.needs,
            "uses": Vec::from_iter(uses),
        });
        let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (name, text) in [
            ("module.json", about.to_string()),
            ("module.wasm", "?".into()),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(text.len() as u64);
            h.set_mode(0o644);
            tar.append_data(&mut h, name, text.as_bytes()).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap()
    }
}

// ---------------------------------------------------------------------------
// What can happen
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Do {
    /// The next version is published at this link.
    Publish(&'static str),
    /// The user looks at what's there.
    Fetch(&'static str),
    /// And takes it.
    Yes,
    /// FileShare looks for something newer.
    Update(&'static str),
    Remove(&'static str),
    /// It's trusted from now on, or no longer.
    Trust(&'static str),
    Restart,
    /// This step of the last one doesn't work.
    Fail(usize),
}

/// What a user has of a module.
#[derive(Clone, Debug, PartialEq)]
struct View {
    /// Where it really comes from.
    from: String,
    version: String,
    /// What it may do, in the words the user knows, or nothing if it can't run.
    may: Option<BTreeSet<String>>,
    trusted: bool,
    /// There's this version to look at.
    newer: Option<String>,
    /// What it needs of the other one.
    uses: Option<Uses>,
    /// From where the module was that stored something.
    stored: Option<String>,
}

type Views = BTreeMap<String, View>;

/// What the users did, for the ideal to go by.
#[derive(Clone, Debug, Default, PartialEq)]
struct Ghost {
    /// What a module from there may do, or that it may do anything.
    allowed: BTreeMap<(String, String), BTreeSet<String>>,
    trusted: BTreeSet<(String, String)>,
    /// What one from there may read that others stored.
    reads: BTreeSet<(String, String)>,
    /// What was there when they last fetched something, and what they saw.
    saw: Option<(Views, Vec<Package>)>,
    /// Something didn't work since it started, and may have left things over.
    messy: bool,
}

struct World {
    dir: PathBuf,
    fake: Fake,
    modules: Arc<Modules>,
    /// Which of the versions is published at each link.
    versions: &'static [&'static [Package]],
    now: Vec<usize>,
    ghost: Ghost,
}

/// All there is of a [`World`], to go back to it.
#[derive(Clone)]
struct Saved {
    files: Vec<(PathBuf, Option<Vec<u8>>)>,
    waiting: Option<(u64, Waiting)>,
    now: Vec<usize>,
    ghost: Ghost,
}

fn host(dir: &Path, fake: &Fake) -> Arc<Modules> {
    let mut place = Place::new(dir.to_owned());
    place.fake = fake.clone();
    let modules = Arc::new_cyclic(|host| Modules {
        shared: Arc::new(Shared::alone(place, host.clone())),
        identity: Identity::generate(),
        built_in: Vec::new(),
        bundled: None,
        all: Default::default(),
        fetched: Default::default(),
        helped: Default::default(),
    });
    modules.launch_added();
    modules
}

fn tree(dir: &Path, below: &Path, files: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten() {
        let entry = entry.unwrap();
        let (at, name) = (entry.path(), below.join(entry.file_name()));
        if at.is_dir() {
            files.push((name.clone(), None));
            tree(&at, &name, files);
        } else {
            files.push((name, Some(std::fs::read(at).unwrap())));
        }
    }
}

fn put(dir: &Path, (at, text): &(PathBuf, Option<Vec<u8>>)) {
    let at = dir.join(at);
    match text {
        Some(text) => std::fs::write(at, text).unwrap(),
        None => std::fs::create_dir(at).unwrap(),
    }
}

impl World {
    fn publish(&self) {
        let published = self.versions.iter().zip(&self.now);
        let published = published.map(|(all, n)| (all[0].from.into(), all[*n]));
        *self.fake.published.lock().unwrap() = published.collect();
    }

    async fn end(&self) {
        let all: Vec<_> = self.modules.all.lock().unwrap().keys().cloned().collect();
        for id in all {
            self.modules.halt(&id).await;
        }
    }

    async fn restart(&mut self) {
        self.end().await;
        self.fake.left.store(0, Ordering::Relaxed);
        self.modules = host(&self.dir, &self.fake);
        (self.ghost.saw, self.ghost.messy) = (None, false);
        self.settle().await;
    }

    /// Start with what's on the disk, also if that ends at each step of it, or
    /// a step doesn't work.
    async fn restart_anyhow(&mut self) {
        self.end().await;
        let mut files = Vec::new();
        tree(&self.dir, Path::new(""), &mut files);
        self.restart().await;
        let (views, kept) = (self.views(), self.kept(true));
        for once in [false, true] {
            for step in 1.. {
                self.end().await;
                let _ = std::fs::remove_dir_all(&self.dir);
                std::fs::create_dir_all(&self.dir).unwrap();
                files.iter().for_each(|f| put(&self.dir, f));
                self.fake.once.store(once, Ordering::Relaxed);
                self.fake.left.store(step, Ordering::Relaxed);
                self.modules = host(&self.dir, &self.fake);
                self.settle().await;
                let left = self.fake.left.load(Ordering::Relaxed);
                if once {
                    assert_eq!(self.views(), views, "what's left over is in the way");
                }
                self.restart().await;
                assert_eq!(self.kept(true), kept, "ended at step {step} of starting");
                if left != if once { 0 } else { ENDED } {
                    break;
                }
            }
        }
    }

    /// They all have had their chance to start, and have stored something.
    async fn settle(&self) {
        let running = || {
            let all = self.modules.all.lock().unwrap();
            let running = all.iter().filter(|(_, p)| p.gets.is_some());
            let running = running.map(|(id, p)| (id.clone(), p.manifest.clone(), p.slot.clone()));
            running.collect::<Vec<_>>()
        };
        for (id, about, slot) in running() {
            while slot.lock().unwrap().problem.is_none() {
                tokio::task::yield_now().await;
            }
            let at = self.dir.join(format!("{id}.data/kept"));
            if !at.exists() {
                std::fs::write(at, &about.description).unwrap();
            }
        }
    }

    fn save(&self) -> Saved {
        let mut files = Vec::new();
        tree(&self.dir, Path::new(""), &mut files);
        let fetched = self.modules.fetched.try_lock().unwrap();
        Saved {
            files,
            waiting: fetched.1.clone().map(|w| (fetched.0, w)),
            now: self.now.clone(),
            ghost: self.ghost.clone(),
        }
    }

    async fn load(&mut self, saved: &Saved) {
        self.end().await;
        self.fake.left.store(0, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&self.dir);
        std::fs::create_dir_all(&self.dir).unwrap();
        // Starting tidies up what's being looked at.
        let looked_at = |at: &Path| at.starts_with(".new");
        let put = |file| put(&self.dir, file);
        let (new, rest): (Vec<_>, Vec<_>) = saved.files.iter().partition(|f| looked_at(&f.0));
        rest.into_iter().for_each(put);
        // Nor what's left over, where it's still running.
        let left = if saved.ghost.messy { ENDED } else { 0 };
        self.fake.left.store(left, Ordering::Relaxed);
        self.modules = host(&self.dir, &self.fake);
        self.fake.left.store(0, Ordering::Relaxed);
        new.into_iter().for_each(put);
        if let Some((n, waiting)) = &saved.waiting {
            let mut waiting = waiting.clone();
            waiting.is_in(&self.dir.join(".new"));
            *self.modules.fetched.try_lock().unwrap() = package::Counted(*n, Some(waiting));
        }
        self.now = saved.now.clone();
        self.ghost = saved.ghost.clone();
        self.publish();
        self.settle().await;
    }

    async fn happen(&mut self, what: Do) -> Result<()> {
        let m = self.modules.clone();
        let did = match what {
            Do::Publish(link) => {
                let n = self.versions.iter().position(|all| all[0].from == link);
                self.now[n.unwrap()] += 1;
                self.publish();
                Ok(())
            }
            Do::Fetch(link) => m.fetch(link.into()).await.map(drop),
            Do::Yes => {
                let token = m.fetched.try_lock().unwrap().0;
                m.install(token).await
            }
            Do::Update(id) => m.update(id).await,
            Do::Remove(id) => m.remove_module(id, false).await.map(drop),
            Do::Trust(id) => m.choose(id, |c| c.trusted = !c.trusted).await,
            Do::Restart => {
                self.restart().await;
                Ok(())
            }
            Do::Fail(_) => unreachable!("only noted"),
        };
        self.settle().await;
        did
    }

    fn views(&self) -> Views {
        let all = self.modules.all.lock().unwrap();
        let view = |p: &Running| {
            let choice = p.chosen.read().unwrap();
            let stored = self.dir.join(format!("{}.data/kept", p.manifest.id));
            View {
                from: p.manifest.description.clone(),
                version: p.manifest.version.clone(),
                may: p.gets.as_ref().map(may),
                trusted: choice.trusted,
                newer: choice.newer.clone(),
                uses: p.manifest.uses.first().cloned(),
                stored: std::fs::read_to_string(stored).ok(),
            }
        };
        all.iter().map(|(id, p)| (id.clone(), view(p))).collect()
    }

    /// All that's on the disk and decides what comes next, in words. Also the
    /// newer versions the user can look at, or not.
    fn kept(&self, newer: bool) -> String {
        let place = &self.modules.shared.place;
        let kept = place.all().unwrap().into_iter().map(|(id, mut k)| {
            let package = k.package.take().unwrap_or_default();
            let about = std::fs::read_to_string(self.dir.join(package).join("module.json"));
            k.choice.checked = 0;
            if !newer {
                (k.choice.newer, k.choice.tag) = (None, None);
            }
            let stored = std::fs::read_to_string(self.dir.join(format!("{id}.data/kept")));
            format!("{id} {k:?} {about:?} {stored:?}\n")
        });
        kept.collect::<String>() + &format!("{:?}", self.files())
    }

    /// The names of all there is, whatever numbers they have.
    fn files(&self) -> Vec<String> {
        let all = std::fs::read_dir(&self.dir).unwrap();
        let name = |e: io::Result<std::fs::DirEntry>| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.replace(|c: char| c.is_ascii_digit(), "#")
        };
        let mut all: Vec<_> = all.map(name).collect();
        all.sort();
        all
    }

    fn on_the_device(&self) -> String {
        let fetched = self.modules.fetched.try_lock().unwrap();
        let waiting = fetched.1.as_ref().map(|w| w.offered().collect::<Vec<_>>());
        format!("{}\n{waiting:?}", self.kept(true))
    }

    fn state(&self) -> String {
        in_words(&self.on_the_device(), &self.now, &self.ghost)
    }
}

fn in_words(device: &str, published: &[usize], ghost: &Ghost) -> String {
    format!("{device}\n{published:?} {ghost:?}")
}

/// What it was allowed, in the words the user knows.
fn may(m: &Manifest) -> BTreeSet<String> {
    let mut may: BTreeSet<String> = m.needs.iter().map(|n| n.says().into()).collect();
    may.extend(m.uses.iter().map(|u| format!("Use the module “{}”", u.id)));
    may
}

impl Package {
    fn wants(&self) -> BTreeSet<String> {
        let mut wants: BTreeSet<String> = self.needs.iter().map(|n| n.says().into()).collect();
        let id = other(self.id).0;
        wants.extend(self.uses.map(|_| format!("Use the module “{id}”")));
        wants
    }
}

// ---------------------------------------------------------------------------
// What should be so
// ---------------------------------------------------------------------------

fn numbers(version: &str) -> (u32, u32) {
    let (a, b) = version.split_once('.').unwrap();
    (a.parse().unwrap(), b.parse().unwrap())
}

/// Version `is` is what someone made for `wanted` can use.
fn suits(is: &str, wanted: &str) -> bool {
    let (is, wanted) = (numbers(is), numbers(wanted));
    is.0 == wanted.0 && is >= wanted
}

/// They need each other, so that neither could be removed.
fn in_a_circle<'a>(uses: impl Iterator<Item = (&'a str, bool)>) -> bool {
    uses.filter(|(_, uses)| *uses).count() > 1
}

/// In every state.
fn always(w: &World) {
    let now = w.views();
    assert!(!in_a_circle(
        now.iter().map(|(id, m)| (&**id, m.uses.is_some()))
    ));
    for (id, m) in &now {
        let who = (id.clone(), m.from.clone());
        // It does only what the user said yes to, for this module from there.
        let nothing = BTreeSet::new();
        let allowed = w.ghost.allowed.get(&who).unwrap_or(&nothing);
        let trusted = w.ghost.trusted.contains(&who);
        assert_eq!(m.trusted, trusted, "{id}: trusted by the user or not");
        let may = m.may.as_ref().unwrap_or(&nothing);
        assert!(trusted || may.is_subset(allowed), "{id} may {may:?}");
        // Another's data only if the user knows.
        let others = m.stored.as_ref().is_some_and(|from| *from != m.from);
        assert!(
            !others || w.ghost.reads.contains(&who),
            "{id} reads others'"
        );
        // What it needs is there.
        if let Some(u) = &m.uses {
            let there = now.get(&u.id).expect("what it needs");
            assert!(
                suits(&there.version, u.version.as_ref().unwrap()),
                "{now:?}"
            );
        }
    }
    // Nothing is left over.
    let mut files: Vec<String> = Vec::new();
    for (id, m) in &now {
        files.push(format!("{id}.#"));
        files.extend(m.stored.as_ref().map(|_| format!("{id}.data")));
    }
    let kept = w.dir.join("modules.json").exists();
    files.extend(kept.then(|| "modules.json".into()));
    let waiting = w.modules.fetched.try_lock().unwrap().1.is_some();
    files.extend(waiting.then(|| ".new".into()));
    files.sort();
    let there = w.files();
    match w.ghost.messy {
        true => assert!(files.iter().all(|f| there.contains(f)), "{there:?}"),
        false => assert_eq!(there, files, "what's on the disk"),
    }
}

/// Whether what came of doing something is right.
async fn act(w: &mut World, what: Do) {
    let before = w.views();
    let did = w.happen(what).await;
    let m = w.modules.clone();
    let newest = |w: &World, link: &str| {
        let all = w.versions.iter().zip(&w.now);
        all.map(|(all, n)| all[*n]).find(|p| p.from == link)
    };
    let now = w.views();
    let mut expected = before.clone();
    match what {
        Do::Publish(_) | Do::Restart | Do::Fail(_) => {}
        Do::Fetch(link) => {
            let fetched = m.fetched.try_lock().unwrap();
            let offered = fetched.1.as_ref().map(|w| w.offered().collect::<Vec<_>>());
            w.ghost.saw = None;
            if did.is_ok() {
                let offered = offered.unwrap();
                let shown = offered.iter().map(|o| {
                    let new = newest(w, &o.from).unwrap();
                    assert_eq!(new.version, o.manifest.version);
                    let there = before.get(new.id).map(|m| &m.version);
                    assert_eq!(o.installed.as_ref(), there);
                    new
                });
                let shown: Vec<_> = shown.collect();
                assert_eq!(shown[0].from, link);
                // All it wants, or that they know already.
                for (new, asks) in shown.iter().zip(offered.iter().map(|o| &o.asks)) {
                    let who = (new.id.to_string(), new.from.to_string());
                    let knows = w.ghost.allowed.get(&who).cloned().unwrap_or_default();
                    let trusted = w.ghost.trusted.contains(&who);
                    let missing = new.wants().into_iter();
                    let mut missing = missing.filter(|x| !knows.contains(x) && !asks.contains(x));
                    assert!(trusted || missing.next().is_none(), "{new:?} {asks:?}");
                    let other = before.get(new.id).is_some_and(|m| m.from != new.from);
                    let told = asks.iter().any(|a| a.contains("what that has stored"));
                    assert_eq!(other, told, "{new:?} {asks:?}");
                }
                w.ghost.saw = Some((before.clone(), shown));
            }
        }
        Do::Yes => {
            let (then, new) = w.ghost.saw.take().unwrap();
            let there = |id: &str| new.iter().find(|p| p.id == id);
            // The others can go on with them.
            let mut stay = before.iter().filter(|(id, _)| there(id).is_none());
            let suit = stay.all(|(_, m)| {
                let uses = m.uses.as_ref();
                let new = uses.and_then(|u| Some((there(&u.id)?, u.version.as_ref()?)));
                new.is_none_or(|(new, wanted)| suits(new.version, wanted))
            });
            let stay = before.iter().filter(|(id, _)| there(id).is_none());
            let stay = stay.map(|(id, m)| (&**id, m.uses.is_some()));
            let all = stay.chain(new.iter().map(|p| (p.id, p.uses.is_some())));
            let circle = in_a_circle(all);
            if then == before && suit && !circle {
                assert!(did.is_ok(), "nothing has changed: {did:?}");
            }
            if did.is_ok() {
                assert!(!circle, "neither could be removed");
                assert!(suit, "what stays can't use it");
                w.ghost.yes(&before, &new);
                for p in &new {
                    let m = expected.remove(p.id);
                    let who = (p.id.to_string(), p.from.to_string());
                    let trusted = w.ghost.trusted.contains(&who);
                    expected.insert(
                        p.id.into(),
                        View {
                            from: p.from.into(),
                            version: p.version.into(),
                            may: now[p.id].may.clone(),
                            trusted,
                            newer: None,
                            uses: now[p.id].uses.clone(),
                            stored: m.and_then(|m| m.stored).or(Some(p.from.into())),
                        },
                    );
                    let may = now[p.id].may.as_ref();
                    let may = may.expect("the user has just said yes to it");
                    assert!(p.wants().is_subset(may), "it can do what it's for");
                }
            }
        }
        Do::Update(id) => {
            for (id, m) in &now {
                let was = &before[id];
                if m.version != was.version {
                    // Something newer, from the same place.
                    assert!(numbers(&m.version) > numbers(&was.version));
                    assert_eq!(m.from, was.from);
                    assert!(m.may.is_some());
                }
            }
            if let Some(was) = before.get(id) {
                let m = &now[id];
                let new = newest(w, &was.from).unwrap();
                let newer = numbers(new.version) > numbers(&was.version);
                // It's installed if it wants no more and what's there suits it.
                let who = (id.to_string(), was.from.clone());
                let may = w.ghost.allowed.get(&who).cloned().unwrap_or_default();
                let may = w.ghost.trusted.contains(&who) || new.wants().is_subset(&may);
                let (other, its) = other(id);
                let there = before.get(other).filter(|b| b.may.is_some());
                let has = new
                    .uses
                    .is_none_or(|v| there.is_some_and(|b| suits(&b.version, v)));
                // It's installed, or the user knows of it, unless what it needs
                // is nowhere.
                let published = new.uses.map(|v| (newest(w, its).unwrap(), v));
                let back = |b: Option<bool>| new.uses.is_some() && b == Some(true);
                let circle = match has {
                    true => back(there.map(|b| b.uses.is_some())),
                    false => back(published.map(|(b, _)| b.uses.is_some())),
                };
                let possible = has || published.is_some_and(|(b, v)| suits(b.version, v));
                let possible = possible && !circle;
                let told = m.newer.as_deref() == Some(new.version);
                let fine = !newer || m.version == new.version || told || !possible;
                assert!(fine, "{did:?}");
                let users = before.values().filter_map(|m| m.uses.as_ref());
                let mut users = users.filter(|u| u.id == id);
                let suit = users.all(|u| suits(new.version, u.version.as_ref().unwrap()));
                if newer && may && has && suit && !circle {
                    assert_eq!(m.version, new.version, "{did:?}");
                }
            }
            for (id, m) in &now {
                let e = expected.get_mut(id).unwrap();
                (e.version, e.may, e.newer) = (m.version.clone(), m.may.clone(), m.newer.clone());
                e.uses = m.uses.clone();
            }
        }
        Do::Remove(id) => {
            let mut others = before.values().filter_map(|m| m.uses.as_ref());
            let needed = others.any(|u| u.id == id);
            assert_eq!(did.is_ok(), before.contains_key(id) && !needed);
            if did.is_ok() {
                expected.remove(id);
                w.ghost.allowed.retain(|(m, _), _| m != id);
                w.ghost.trusted.retain(|(m, _)| m != id);
                w.ghost.reads.retain(|(m, _)| m != id);
            }
        }
        Do::Trust(id) => {
            assert!(did.is_ok());
            let m = expected.get_mut(id).unwrap();
            m.trusted = !m.trusted;
            m.may = now[id].may.clone();
            let who = (id.to_string(), m.from.clone());
            match m.trusted {
                true => _ = w.ghost.trusted.insert(who),
                false => _ = w.ghost.trusted.remove(&who),
            }
        }
    }
    assert_eq!(now, expected, "{what:?}: {did:?}");
    always(w);
}

impl Ghost {
    /// The user saw these and said yes.
    fn yes(&mut self, before: &Views, new: &[Package]) {
        for p in new {
            let other = before.get(p.id).filter(|m| m.from != p.from);
            let is = |(m, from): &(String, String)| m == p.id && from == p.from;
            self.allowed.retain(|who, _| who.0 != p.id || is(who));
            self.trusted.retain(|who| who.0 != p.id || is(who));
            self.reads.retain(|who| who.0 != p.id || is(who));
            let who = (p.id.to_string(), p.from.to_string());
            if other.is_some() {
                self.reads.insert(who.clone());
            }
            if !self.trusted.contains(&who) {
                self.allowed.entry(who).or_default().extend(p.wants());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Going everywhere
// ---------------------------------------------------------------------------

fn hash(state: &str) -> blake3::Hash {
    blake3::hash(state.as_bytes())
}

#[derive(Default)]
struct Graph {
    seen: HashSet<blake3::Hash>,
    todo: VecDeque<(Saved, Vec<Do>)>,
    busy: usize,
    /// What it came to where one step or the other didn't work, by all that
    /// this depends on.
    failed: HashMap<blake3::Hash, Arc<Vec<Failed>>>,
    /// The disks it was started with, up to each step of that.
    started: HashSet<blake3::Hash>,
}

struct Failed {
    step: usize,
    then: Saved,
    /// In words.
    device: String,
    /// It's done all the same.
    done: bool,
}

/// Do something. What it comes to, and in words.
async fn go(w: &mut World, from: &Saved, what: Do) -> (Saved, String) {
    w.load(from).await;
    act(w, what).await;
    (w.save(), w.state())
}

/// Do something again with the power going out at each step of it, or with a
/// step that doesn't work, and see that it's done or that nothing has changed.
async fn fail(
    w: &mut World,
    graph: &Mutex<Graph>,
    from: &Saved,
    what: Do,
    after: &Saved,
) -> Arc<Vec<Failed>> {
    if matches!(what, Do::Publish(_) | Do::Restart) {
        return Arc::default();
    }
    w.load(from).await;
    let before = w.views();
    // Not what the user knows, or what's published if nobody looks.
    let looks = matches!(what, Do::Fetch(_) | Do::Update(_)).then(|| w.now.clone());
    let how = hash(&format!("{what:?} {looks:?} {}", w.on_the_device()));
    if let Some(known) = graph.lock().unwrap().failed.get(&how) {
        return known.clone();
    }
    let kept = |w: &World| [w.kept(true), w.kept(false)];
    w.restart().await;
    let kept_before = kept(w);
    w.load(after).await;
    let then = w.views();
    // It would be the same after a restart.
    w.restart().await;
    assert_eq!(w.views(), then, "after a restart");
    let kept_after = kept(w);
    let mut all = Vec::new();
    for once in [false, true] {
        // That something didn't work, the user may be told.
        let noted = |views: &Views| {
            let mut views = views.clone();
            views.values_mut().for_each(|m| m.newer = None);
            views
        };
        for step in 1.. {
            w.load(from).await;
            w.fake.once.store(once, Ordering::Relaxed);
            w.fake.left.store(step, Ordering::Relaxed);
            let _ = w.happen(what).await;
            let left = w.fake.left.swap(0, Ordering::Relaxed);
            // It's done with fewer steps.
            if left != if once { 0 } else { ENDED } {
                break;
            }
            let now = w.views();
            if once {
                let done = noted(&now) == noted(&then);
                let undone = noted(&now) == noted(&before);
                assert!(done || undone, "{what:?}, no step {step}: {now:?}");
                all.push(Failed {
                    step,
                    then: w.save(),
                    device: w.on_the_device(),
                    done,
                });
            }
            let disk = hash(&w.kept(true));
            let new = graph.lock().unwrap().started.insert(disk);
            match new {
                true => w.restart_anyhow().await,
                false => w.restart().await,
            }
            if once {
                // It goes on, and has it as it's on the disk.
                assert_eq!(w.views(), now, "{what:?}, no step {step}");
            }
            let one = usize::from(once);
            let (kept, before, after) = (&kept(w)[one], &kept_before[one], &kept_after[one]);
            assert!(
                kept == before || kept == after,
                "{what:?}, step {step}, once {once}:\n{kept}\nbefore:\n{before}\nafter:\n{after}"
            );
        }
    }
    let all = Arc::new(all);
    graph.lock().unwrap().failed.insert(how, all.clone());
    all
}

impl Failed {
    /// How it goes on if it was done from there.
    fn on(&self, from: &Saved, after: &Saved) -> (Saved, String) {
        let mut then = Saved {
            now: from.now.clone(),
            ghost: if self.done { &after.ghost } else { &from.ghost }.clone(),
            ..self.then.clone()
        };
        then.ghost.messy = true;
        then.ghost.saw = then.ghost.saw.filter(|_| then.waiting.is_some());
        let state = in_words(&self.device, &then.now, &then.ghost);
        (then, state)
    }
}

/// Go everywhere with these, of which the first versions are published. Also
/// on from where a step didn't work, if it `goes_on`: once until it's started
/// again.
fn explore(versions: &'static [&'static [Package]], what: &[Do], goes_on: bool) {
    let began = Instant::now();
    // In memory if possible: little files, synced many thousands of times.
    let tmp = tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir());
    let tmp = tmp.unwrap();
    let start = Saved {
        files: Vec::new(),
        waiting: None,
        now: vec![0; versions.len()],
        ghost: Ghost::default(),
    };
    let graph = Mutex::new(Graph::default());
    graph.lock().unwrap().todo.push_back((start, Vec::new()));
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let stop = AtomicBool::new(false);
    let done = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for n in 0..threads {
            let (graph, stop, done) = (&graph, &stop, &done);
            let dir = tmp.path().join(n.to_string());
            scope.spawn(move || {
                let mut rt = tokio::runtime::Builder::new_current_thread();
                let rt = rt.enable_all().build().unwrap();
                let _in = rt.enter();
                std::fs::create_dir_all(&dir).unwrap();
                let fake = Fake::default();
                let mut w = World {
                    modules: host(&dir, &fake),
                    dir,
                    fake,
                    versions,
                    now: vec![0; versions.len()],
                    ghost: Ghost::default(),
                };
                while !stop.load(Ordering::Relaxed) {
                    let mut g = graph.lock().unwrap();
                    let Some((from, way)) = g.todo.pop_front() else {
                        if g.busy == 0 {
                            return;
                        }
                        drop(g);
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    };
                    g.busy += 1;
                    drop(g);
                    let told = Told(stop, format!("{way:?}"));
                    rt.block_on(w.load(&from));
                    always(&w);
                    drop(told);
                    let could = what.iter().filter(|what| w.could(**what));
                    for &what in could.collect::<Vec<_>>() {
                        let mut way = way.clone();
                        way.push(what);
                        let _told = Told(stop, format!("{way:?}"));
                        let (after, state) = rt.block_on(go(&mut w, &from, what));
                        let mut next = vec![(after, state, way)];
                        for f in rt
                            .block_on(fail(&mut w, graph, &from, what, &next[0].0))
                            .iter()
                        {
                            if goes_on && !from.ghost.messy {
                                let (then, state) = f.on(&from, &next[0].0);
                                let mut way = next[0].2.clone();
                                way.push(Do::Fail(f.step));
                                next.push((then, state, way));
                            }
                        }
                        done.lock().unwrap().push(what);
                        let mut g = graph.lock().unwrap();
                        for (next, state, way) in next {
                            if g.seen.insert(hash(&state)) {
                                g.todo.push_back((next, way));
                            }
                        }
                    }
                    graph.lock().unwrap().busy -= 1;
                }
            });
        }
    });
    let done = done.into_inner().unwrap();
    for what in what {
        assert!(done.contains(what), "it never came to {what:?}");
    }
    println!(
        "{} states, {} steps, {:?}",
        graph.into_inner().unwrap().seen.len(),
        done.len(),
        began.elapsed()
    );
}

/// Says how it got to what's wrong, and has the others stop as well.
struct Told<'a>(&'a AtomicBool, String);

impl Drop for Told<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() && !self.0.swap(true, Ordering::Relaxed) {
            println!("after {}", self.1);
        }
    }
}

impl World {
    fn could(&self, what: Do) -> bool {
        let there = |id| self.modules.running(id).is_ok();
        match what {
            Do::Publish(link) => {
                let n = self.versions.iter().position(|all| all[0].from == link);
                let n = n.unwrap();
                self.now[n] + 1 < self.versions[n].len()
            }
            Do::Yes => self.modules.fetched.try_lock().unwrap().1.is_some(),
            Do::Update(id) | Do::Remove(id) | Do::Trust(id) => there(id),
            Do::Fetch(_) | Do::Restart => true,
            Do::Fail(_) => false,
        }
    }
}

const X: &str = "https://x.example/a.tar.gz";
const Y: &str = "https://y.example/b.tar.gz";

const fn a(version: &'static str, needs: &'static [Need], uses: Option<&'static str>) -> Package {
    Package {
        id: "aa",
        from: OURS,
        version,
        needs,
        uses,
    }
}

const fn b(from: &'static str, version: &'static str, needs: &'static [Need]) -> Package {
    Package {
        id: "bb",
        from,
        version,
        needs,
        uses: None,
    }
}

/// One module, also one by somebody else with the same name.
const ONE: &[&[Package]] = &[
    &[
        a("1.0", &[Need::Internet], None),
        a("1.1", &[Need::Internet], None),
        a("1.2", &[Need::Internet, Need::Disk], None),
    ],
    &[Package {
        from: X,
        ..a("1.1", &[Need::Internet, Need::Files], None)
    }],
];

/// One that comes to need another, which is also there from somewhere else,
/// and then a later one that's no longer the same.
const TWO: &[&[Package]] = &[
    &[
        a("1.0", &[], None),
        a("1.1", &[], Some("1.0")),
        a("2.0", &[], Some("2.0")),
    ],
    &[b(B, "1.0", &[]), b(B, "2.0", &[])],
    &[b(Y, "1.0", &[])],
];

/// One that comes to need a newer one, which wants more.
const NEWER: &[&[Package]] = &[
    &[a("1.0", &[], Some("1.0")), a("1.1", &[], Some("1.1"))],
    &[b(B, "1.0", &[]), b(B, "1.1", &[Need::Internet])],
];

/// One that's needed, and comes to need the first one in turn.
const EACH_OTHER: &[&[Package]] = &[
    &[a("1.0", &[], Some("1.0")), a("1.1", &[], None)],
    &[
        b(B, "1.0", &[]),
        Package {
            uses: Some("1.0"),
            ..b(B, "1.1", &[])
        },
    ],
];

/// One whose maker goes back to an older version of what it uses, as does the
/// maker of that.
const BACK: &[&[Package]] = &[
    &[a("1.0", &[], Some("2.0")), a("1.1", &[], Some("1.0"))],
    &[b(B, "2.0", &[]), b(B, "1.0", &[])],
];

/// As much of it as goes with every test run.
#[test]
fn in_short() {
    use Do::*;
    let what = [Publish(OURS), Fetch(OURS), Yes, Update("aa"), Remove("aa")];
    explore(ONE, &what, true);
}

#[test]
#[ignore = "see formal/check.sh"]
fn one() {
    use Do::*;
    let what = [
        Publish(OURS),
        Fetch(OURS),
        Fetch(X),
        Yes,
        Update("aa"),
        Remove("aa"),
        Trust("aa"),
        Restart,
    ];
    explore(ONE, &what, true);
}

#[test]
#[ignore = "see formal/check.sh"]
fn two() {
    use Do::*;
    let what = [
        Publish(OURS),
        Publish(B),
        Fetch(OURS),
        Fetch(B),
        Fetch(Y),
        Yes,
        Update("aa"),
        Update("bb"),
        Remove("aa"),
        Remove("bb"),
    ];
    explore(TWO, &what, false);
}

#[test]
#[ignore = "see formal/check.sh"]
fn newer() {
    use Do::*;
    let what = [
        Publish(OURS),
        Publish(B),
        Fetch(OURS),
        Fetch(B),
        Yes,
        Update("aa"),
        Update("bb"),
        Remove("aa"),
        Remove("bb"),
        Trust("bb"),
    ];
    explore(NEWER, &what, true);
    explore(BACK, &what, false);
    explore(EACH_OTHER, &what, false);
}
