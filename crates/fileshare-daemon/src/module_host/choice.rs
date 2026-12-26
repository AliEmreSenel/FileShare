//! Which modules were added, and what the user chose for them. That's in one
//! file, which is only ever written as a whole: what it says is so, and what
//! it doesn't name is left over. So whenever FileShare ends while modules come
//! and go, all of them are as they were before, or as they should be after.

use super::{
    package::{open, Got},
    wasm,
};
use fileshare_core::store::write_atomic;
use fileshare_ipc::{
    module::{Capability, Manifest, Need},
    Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Choice {
    /// It may do whatever a module can.
    pub trusted: bool,
    /// The folders it may use, if it asks for any.
    pub folders: Vec<PathBuf>,
    /// One that changes files does so with all of them, not only with what
    /// it's picked for.
    pub always: bool,
    /// The link it came from, to look for newer versions,
    pub from: Option<String>,
    /// what that said of the version it had (its `ETag`),
    pub tag: Option<String>,
    /// and when it was last asked, in seconds since 1970.
    pub checked: u64,
    /// There's this version, which wants more than the one that's here.
    pub newer: Option<String>,
    /// What the user allowed one they added, as in [`wants`].
    pub allowed: BTreeSet<String>,
}

impl Default for Choice {
    fn default() -> Self {
        Self {
            trusted: false,
            folders: Vec::new(),
            always: true,
            from: None,
            tag: None,
            checked: 0,
            newer: None,
            allowed: BTreeSet::new(),
        }
    }
}

pub type Chosen = Arc<RwLock<Choice>>;

/// What a module wants: how that's kept, and what the user is asked.
fn wants(m: &Manifest) -> impl Iterator<Item = (String, String)> + '_ {
    const RECEIVES: &str = "See and change what's in your folder for received files";
    let receives = m.can(Capability::Receive);
    let receives = receives.then(|| ("receive".into(), RECEIVES.into()));
    let needs = m.needs.iter().map(|n| (kept(*n), n.says().into()));
    let uses = m.uses.iter();
    let uses = uses.map(|u| {
        (
            format!("use:{}", u.id),
            format!("Use the module “{}”", u.id),
        )
    });
    receives.into_iter().chain(needs).chain(uses)
}

fn kept(need: Need) -> String {
    let name = serde_json::json!(need);
    name.as_str().unwrap_or_default().into()
}

impl Choice {
    /// What this module wants that wasn't allowed yet, as the user is asked.
    pub fn asks(&self, about: &Manifest) -> Vec<String> {
        let all_modules = self.allowed.contains(&kept(Need::Modules));
        let may = |what: &str| {
            self.trusted || self.allowed.contains(what) || what.starts_with("use:") && all_modules
        };
        let wants = wants(about).filter(|(what, _)| !may(what));
        wants.map(|(_, ask)| ask).collect()
    }

    /// The user was asked that, and said yes. What one they trust wants, they
    /// aren't asked.
    pub fn allow(&mut self, about: &Manifest) {
        if !self.trusted {
            self.allowed.extend(wants(about).map(|(what, _)| what));
        }
    }

    /// Whether it was made for a module from there.
    pub fn is_from(&self, link: &Option<String>) -> bool {
        self.from.is_some() && self.from == *link
    }

    /// As much of this as counts for a module from there: another maker isn't
    /// trusted for the first one's sake.
    pub fn for_one_from(self, link: &Option<String>) -> Self {
        if self.is_from(link) {
            return self;
        }
        Self {
            always: self.always,
            ..Self::default()
        }
    }

    /// The module, with what it's really allowed.
    pub fn allows(&self, about: &Manifest) -> Manifest {
        let mut about = about.clone();
        if self.trusted {
            about.needs = Need::ALL.into();
            if about.service.is_none() {
                about.needs.retain(|n| *n != Need::Administrator);
            }
        }
        about
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    /// The folder with its package, if the user added it.
    pub package: Option<String>,
    /// It was removed, and what it has left is still to go.
    pub gone: bool,
    #[serde(flatten)]
    pub choice: Choice,
}

pub type All = BTreeMap<String, Kept>;

/// The modules or what they may do have changed: maybe what couldn't be
/// installed by itself can be now.
pub fn look_again(all: &mut All) {
    let noted = all.values_mut().filter(|k| k.choice.newer.is_some());
    noted.for_each(|k| k.choice.tag = None);
}

/// The folder with all that's kept of modules: that file, their packages as
/// `ID.NUMBER`, what each has stored as `ID.data`, and what's being fetched.
/// It's changed only here, and by one at a time: see `Modules::fetched`.
#[derive(Clone, Default)]
pub struct Place {
    pub dir: PathBuf,
    /// One changes the file at a time.
    writing: Arc<Mutex<()>>,
    /// What a test has in the place of a real disk and the internet.
    #[cfg(test)]
    pub fake: super::ideal::Fake,
}

impl Place {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            writing: Arc::default(),
            #[cfg(test)]
            fake: Default::default(),
        }
    }

    fn step(&self) -> Result<()> {
        #[cfg(test)]
        self.fake.step()?;
        Ok(())
    }

    /// Get a package.
    pub fn open(
        &self,
        from: &str,
        tag: Option<String>,
        until: Instant,
    ) -> std::result::Result<Option<Got>, String> {
        #[cfg(test)]
        if let Some(got) = self.fake.open(from, &tag) {
            return Ok(got);
        }
        open(from, tag, until)
    }

    pub fn all(&self) -> Result<All> {
        match std::fs::read(self.dir.join("modules.json")) {
            Ok(text) => Ok(serde_json::from_slice(&text)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(All::new()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn of(&self, id: &str) -> Result<Choice> {
        Ok(self.all()?.remove(id).unwrap_or_default().choice)
    }

    pub fn change(&self, change: impl FnOnce(&mut All)) -> Result<()> {
        let _writing = self.writing.lock().unwrap();
        let mut all = self.all()?;
        change(&mut all);
        let text = serde_json::to_vec_pretty(&all)?;
        self.step()?;
        write_atomic(&self.dir.join("modules.json"), &text)?;
        Ok(())
    }

    /// What the module keeps for itself.
    pub fn data(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.data"))
    }

    /// Have an unpacked package here. The folder it's in from now on, but it's
    /// left over until that's [kept](Kept::package).
    pub fn put(&self, id: &str, package: &Path) -> Result<String> {
        let names = (1..).map(|n: u64| format!("{id}.{n}"));
        let mut free = names.filter(|name| !self.dir.join(name).exists());
        let name = free.next().expect("one of all numbers");
        self.step()?;
        std::fs::rename(package, self.dir.join(&name))?;
        // Before the file says that it's there.
        #[cfg(unix)]
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(name)
    }

    /// Remove what's left over.
    pub fn tidy(&self) -> Result<()> {
        let all = self.all()?;
        for entry in std::fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let name = name.to_str().unwrap_or_default();
            let Some((id, what)) = name.split_once('.') else {
                continue;
            };
            let kept = all.get(id).filter(|k| !k.gone);
            let kept = kept.and_then(|k| k.package.as_deref()) == Some(name);
            if !kept && what.parse::<u64>().is_ok() {
                self.clear(name)?;
            }
        }
        let gone = all.iter().filter(|(_, k)| k.gone);
        for (id, _) in gone.clone() {
            wasm::forget(&self.dir, id);
            self.clear(&format!("{id}.data"))?;
        }
        if gone.count() > 0 {
            self.change(|all| all.retain(|_, k| !k.gone))?;
        }
        Ok(())
    }

    /// Remove one of the folders, which may not be there.
    pub fn clear(&self, name: &str) -> Result<()> {
        let dir = self.dir.join(name);
        self.step()?;
        #[cfg(test)]
        self.fake.half_clear(&dir)?;
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    /// Remove what was being fetched or written when FileShare last ended.
    pub fn start(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().filter(|n| n.starts_with('.'));
            match name {
                Some(name) if entry.path().is_dir() => self.clear(name)?,
                Some(_) => std::fs::remove_file(entry.path())?,
                None => {}
            }
        }
        self.tidy()
    }
}

/// Have all of a folder on the disk for sure, so that a power cut can't leave
/// half of a package under its final name.
pub fn sync(dir: &Path) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let at = entry?.path();
        if at.is_dir() {
            sync(&at)?;
            continue;
        }
        // Windows syncs only what's open for writing.
        let mut file = std::fs::OpenOptions::new();
        file.read(true).write(cfg!(windows)).open(&at)?.sync_all()?;
    }
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}
