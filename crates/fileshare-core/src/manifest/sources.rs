//! The files of a send, found one after the other: there can be millions.

use super::{sent_name, Names, MAX_PATH_BYTES};
use crate::{
    cdc,
    drives::{self, Drives},
    engine::fsio::as_it_waits,
    Error, Result, PROTOCOL_VERSION_CDC, PROTOCOL_VERSION_CUTS,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    path::{Path, PathBuf},
    sync::Arc,
};

/// A file the sender will offer, before hashing.
#[derive(Clone, Debug)]
pub struct SourceFile {
    pub path: PathBuf,
    pub rel: String,
}

/// Why a file to send can't be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Unread {
    /// It isn't what was offered any more.
    Other,
    /// It's about this one only: it was moved, nobody lets us read it, or the
    /// disk can't.
    Itself,
    /// This isn't there, nor is anything in it.
    Away(PathBuf),
    /// It never will be again.
    Gone,
    /// It may help to wait.
    Else,
}

impl Unread {
    /// Whether that's only for the users to know. If it's `anyway`, nobody waits
    /// for what can't be read right now.
    pub fn passes(&self, anyway: bool) -> bool {
        anyway || matches!(self, Self::Other | Self::Itself | Self::Gone)
    }

    /// Asks the disk, where `place` is what they're all in.
    pub fn of(drives: &Drives, place: &Path, path: &Path, e: &std::io::Error) -> Self {
        use std::io::ErrorKind::*;
        // Of different folders, it's about the one this is in.
        let all = match place.as_os_str().is_empty() {
            true => path.parent().unwrap_or(place),
            false => place,
        };
        // One may be closed to us or damaged, or all are.
        let whole = || match all.metadata() {
            Ok(m) if m.is_dir() => std::fs::read_dir(all).is_err(),
            m => m.is_err(),
        };
        let away = || {
            let gone = || !place.as_os_str().is_empty() && !place.exists();
            let there = path.parent().is_some_and(|dir| dir.exists());
            drives
                .away(path)
                .or_else(|| (!there && gone()).then(|| place.into()))
        };
        match e.kind() {
            UnexpectedEof | IsADirectory | NotADirectory => Self::Other,
            NotFound if drives.once(path) => Self::Gone,
            NotFound => away().map_or(Self::Itself, Self::Away),
            _ if in_use(e) || !whole() => Self::Itself,
            _ => Self::Else,
        }
    }
}

/// Another program keeps everyone else from reading it.
pub fn in_use(e: &std::io::Error) -> bool {
    // ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION.
    cfg!(windows) && matches!(e.raw_os_error(), Some(32 | 33))
}

/// Where a file is among those of a send, to go on from there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// Which of the picked ones it is, or is in.
    picked: usize,
    #[serde(with = "crate::store::path")]
    below: PathBuf,
}

/// Those that go into one offer.
#[derive(Default)]
pub struct Found {
    /// With their sizes.
    pub files: Vec<(SourceFile, u64)>,
    /// The first of those that no longer fit.
    pub more: Option<Place>,
}

/// The most that a file takes in the list of an offer without its name: a hash,
/// and numbers.
const LISTED: usize = 60;

pub(super) fn listed(rel: &str) -> usize {
    rel.len() + LISTED
}

/// Expand user-selected paths (files or directories) into source files with
/// relative names. Directories keep their own name as the top component.
/// Names no other system could store are changed, and so are those that two
/// have (see [`sent_name`]).
pub fn collect_sources(paths: &[PathBuf]) -> Result<Vec<SourceFile>> {
    Sources::new(paths, None)?.collect()
}

/// What's in the folders, and isn't sent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Passed {
    links: u64,
    /// Neither files nor folders.
    others: u64,
    empty: u64,
    /// Too deep down for any device.
    deep: u64,
}

impl std::ops::AddAssign for Passed {
    fn add_assign(&mut self, more: Self) {
        self.links += more.links;
        self.others += more.others;
        self.empty += more.empty;
        self.deep += more.deep;
    }
}

impl Passed {
    /// For the sender to know, if there's anything.
    pub fn told(&self) -> Option<String> {
        let all = [
            (self.links, "link", "links"),
            (self.empty, "empty folder", "empty folders"),
            (self.others, "pipe or device", "pipes or devices"),
            (
                self.deep,
                "file too deep in folders",
                "files too deep in folders",
            ),
        ];
        let some = all.into_iter().filter(|(n, ..)| *n > 0);
        let some = some.map(|(n, one, more)| format!("{n} {}", if n == 1 { one } else { more }));
        let some: Vec<_> = some.collect();
        (!some.is_empty()).then(|| format!("Not sent, as it can't be: {}.", some.join(", ")))
    }
}

/// Goes through them, in an order that stays the same.
#[derive(Default)]
pub struct Sources {
    /// Of the folders it has come to.
    pub passed: Passed,
    picked: std::vec::IntoIter<(usize, PathBuf, String)>,
    /// Folders it's in, from the outside in.
    open: Vec<Folder>,
    /// Which of the picked ones it's at.
    at: (usize, PathBuf),
    /// Found, and not taken yet.
    next: Option<(SourceFile, Place)>,
    /// Go past what can't be read.
    pub lenient: Option<bool>,
    pub drives: Arc<Drives>,
    /// Where to go on from.
    from: Option<Place>,
}

struct Folder {
    path: PathBuf,
    rel: String,
    disk: Option<u64>,
    left: std::vec::IntoIter<(OsString, bool)>,
    /// Of files that come next.
    sizes: HashMap<PathBuf, u64>,
    names: Names,
    passed: Passed,
}

impl Folder {
    fn open(path: PathBuf, rel: String) -> std::io::Result<Self> {
        let (mut left, mut passed) = (Vec::new(), Passed::default());
        for e in std::fs::read_dir(&path)? {
            let e = e?;
            let ft = e.file_type()?;
            // A link may lead anywhere, and whoever opens a pipe waits.
            match ft.is_dir() || ft.is_file() {
                true => left.push((e.file_name(), ft.is_dir())),
                false if ft.is_symlink() => passed.links += 1,
                false => passed.others += 1,
            }
        }
        passed.empty = u64::from(left.is_empty() && passed == Passed::default());
        left.sort_unstable();
        Ok(Self {
            disk: drives::disk(&path),
            path,
            rel,
            left: left.into_iter(),
            sizes: HashMap::new(),
            names: Names::new(),
            passed,
        })
    }

    /// Where the next one is, what it's sent as, and whether it's a folder.
    fn next(&mut self) -> Option<(PathBuf, String, bool)> {
        let (name, dir) = self.left.next()?;
        let rel = format!("{}/{}", self.rel, sent_name(&name, &mut self.names));
        Some((self.path.join(name), rel, dir))
    }
}

impl Sources {
    /// All of them, or those from a place on. The one there is always among
    /// them, even if it's gone.
    pub fn new(paths: &[PathBuf], from: Option<&Place>) -> Result<Self> {
        let (mut names, mut once) = (Names::new(), HashSet::new());
        let mut picked = Vec::new();
        for (n, p) in paths.iter().enumerate() {
            if !once.insert(p) {
                continue;
            }
            let name = p
                .file_name()
                .ok_or_else(|| Error::Other(format!("{} has no name to send.", p.display())))?;
            picked.push((n, p.clone(), sent_name(name, &mut names)));
        }
        picked.retain(|p| from.is_none_or(|from| p.0 >= from.picked));
        Ok(Self {
            picked: picked.into_iter(),
            from: from.cloned(),
            ..Self::default()
        })
    }

    /// Whether what was picked can be looked into.
    fn is_there(&self, path: &Path) -> Result<bool> {
        match self.drives.away(path) {
            Some(at) if self.lenient != Some(true) => Err(Error::Away(at)),
            away => Ok(away.is_none()),
        }
    }

    /// The same for one that's in there: it may be a drive of its own.
    fn is_on(&self, path: &Path) -> Result<bool> {
        match self.drives.is_left(path) {
            true if self.lenient != Some(true) => Err(Error::Away(path.into())),
            left => Ok(!left),
        }
    }

    fn enter(&mut self, folder: Folder) {
        let within = self.open.last();
        if within.is_some_and(|within| within.disk != folder.disk) {
            self.drives.add([folder.path.clone()]);
        }
        self.open.push(folder);
    }

    fn go_to(&mut self, from: &Place) -> Result<()> {
        if from.below.as_os_str().is_empty() {
            return Ok(());
        }
        let Some((n, mut path, mut rel)) = self.picked.next() else {
            return Ok(());
        };
        self.at = (n, path.clone());
        let root = path.clone();
        let (drives, anyway) = (self.drives.clone(), self.lenient == Some(true));
        let of = |path: &Path, e: &_| Unread::of(&drives, &root, path, e);
        // Whether all folders on the way are still there.
        let mut there = self.is_there(&root)?;
        if there {
            match Folder::open(path.clone(), rel.clone()) {
                Ok(f) => self.enter(f),
                Err(_) if anyway => there = false,
                Err(e) => return Err(Error::Unreadable(root.clone(), e)),
            }
        }
        for part in &from.below {
            let mut none = Names::new();
            let names = match self.open.last_mut() {
                Some(f) if there => {
                    // Also named, or those that follow would be named otherwise.
                    while f.left.as_slice().first().is_some_and(|n| *n.0 < *part) {
                        f.next();
                    }
                    if f.left.as_slice().first().is_some_and(|n| n.0 == *part) {
                        f.left.next();
                    }
                    &mut f.names
                }
                _ => &mut none,
            };
            path.push(part);
            rel = format!("{rel}/{}", sent_name(part, names));
            there = there && self.is_on(&path)?;
            if there {
                match Folder::open(path.clone(), rel.clone()) {
                    Ok(f) => self.enter(f),
                    Err(e) if of(&path, &e).passes(anyway) => there = false,
                    Err(e) => return Err(Error::Unreadable(path, e)),
                }
            }
        }
        // A folder by now, where there was a file.
        if there {
            self.open.pop();
        }
        self.next = Some((SourceFile { path, rel }, from.clone()));
        Ok(())
    }

    /// The next ones: as many as an offer has `room` for, and that surely have no
    /// more chunks than `most`, but at least one.
    pub fn part(&mut self, room: usize, most: u64) -> Result<Found> {
        let (mut list, mut chunks) = (0, 0u64);
        let mut found = Found::default();
        while let Some((file, place)) = self.find()? {
            let size = self.size(&file.path);
            list += listed(&file.rel);
            let some = [PROTOCOL_VERSION_CDC, PROTOCOL_VERSION_CUTS].map(|v| cdc::most(v, 0, size));
            chunks = chunks.saturating_add(some[0].max(some[1]));
            if !found.files.is_empty() && (list > room || chunks > most) {
                found.more = Some(place.clone());
                self.next = Some((file, place));
                break;
            }
            found.files.push((file, size));
        }
        Ok(found)
    }

    /// How large this one is, that was just found. On a network drive it takes
    /// hardly longer to ask about those next to it as well.
    fn size(&mut self, file: &Path) -> u64 {
        let ask = |file: &PathBuf| std::fs::metadata(file).map_or(0, |m| m.len());
        let within = self.open.last_mut();
        let Some(dir) = within.filter(|dir| file.parent() == Some(&*dir.path)) else {
            return ask(&file.into());
        };
        if let Some(size) = dir.sizes.remove(file) {
            return size;
        }
        let next = dir.left.as_slice().iter().filter(|(_, dir)| !dir);
        let next = next.take(1023).map(|(name, _)| dir.path.join(name));
        let all: Vec<_> = [file.into()].into_iter().chain(next).collect();
        let sizes = as_it_waits(&all, ask);
        dir.sizes.extend(all.into_iter().zip(sizes));
        dir.sizes.remove(file).unwrap_or(0)
    }

    fn file(&self, path: PathBuf, rel: String) -> (SourceFile, Place) {
        let below = path.strip_prefix(&self.at.1).unwrap_or(Path::new(""));
        let place = Place {
            picked: self.at.0,
            below: below.to_path_buf(),
        };
        (SourceFile { path, rel }, place)
    }

    fn find(&mut self) -> Result<Option<(SourceFile, Place)>> {
        if let Some(from) = self.from.take() {
            self.go_to(&from)?;
        }
        if let Some(next) = self.next.take() {
            return Ok(Some(next));
        }
        loop {
            let (path, rel, dir) = match self.open.last_mut() {
                Some(folder) => match folder.next() {
                    // Listed, for both users to know that it's gone.
                    Some((path, rel, dir)) => {
                        let there = !dir || self.is_on(&path)?;
                        (path, rel, dir && there)
                    }
                    None => {
                        self.open.pop();
                        continue;
                    }
                },
                None => {
                    let Some((n, path, rel)) = self.picked.next() else {
                        return Ok(None);
                    };
                    self.at = (n, path.clone());
                    let there = self.is_there(&path)?;
                    let (dir, file) = match std::fs::metadata(&path) {
                        Ok(meta) if there => (meta.is_dir(), meta.is_file()),
                        // Listed, for both users to know that it's gone.
                        Ok(_) => (false, true),
                        Err(_) if self.lenient.is_some() => (false, true),
                        Err(e) => return Err(Error::Unreadable(path, e)),
                    };
                    // A pipe would keep whoever opens it waiting, and a device
                    // never end.
                    if !dir && !file {
                        return Err(Error::Other(format!(
                            "{} isn't a file or a folder.",
                            path.display()
                        )));
                    }
                    (path, rel, dir)
                }
            };
            if !dir && rel.len() > MAX_PATH_BYTES {
                self.passed.deep += 1;
                continue;
            }
            if !dir {
                return Ok(Some(self.file(path, rel)));
            }
            match Folder::open(path.clone(), rel.clone()) {
                Ok(f) => {
                    self.passed += f.passed;
                    self.enter(f);
                }
                // Listed like a file, for both users to know of it.
                Err(e) if self.passes(&path, &e) => {
                    return Ok(Some(self.file(path, rel)));
                }
                Err(e) => return Err(Error::Unreadable(path, e)),
            }
        }
    }
}

impl Sources {
    fn passes(&self, path: &Path, e: &std::io::Error) -> bool {
        let unread = Unread::of(&self.drives, &self.at.1, path, e);
        self.lenient.is_some_and(|anyway| unread.passes(anyway))
    }
}

impl Iterator for Sources {
    type Item = Result<SourceFile>;

    fn next(&mut self) -> Option<Self::Item> {
        Some(self.find().transpose()?.map(|(file, _)| file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What isn't sent of a folder is counted once, whichever file it goes on
    /// from.
    #[cfg(unix)]
    #[test]
    fn what_is_passed_over_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let at = |path: &str| dir.path().join(path);
        for path in ["a/b/c", "a/empty", "a/z/empty"] {
            std::fs::create_dir_all(at(path)).unwrap();
        }
        for path in ["a/1", "a/b/2", "a/b/c/3", "a/z/4"] {
            std::fs::write(at(path), path).unwrap();
        }
        for path in ["a/b/to", "a/z/to"] {
            std::os::unix::fs::symlink("/", at(path)).unwrap();
        }
        let _pipe = std::os::unix::net::UnixListener::bind(at("a/b/c/pipe")).unwrap();
        for stop in 0..4 {
            let mut walk = Sources::new(&[at("a")], None).unwrap();
            (0..stop).for_each(|_| assert!(walk.next().is_some()));
            let (_, place) = walk.find().unwrap().unwrap();
            let mut left = Sources::new(&[at("a")], Some(&place)).unwrap();
            assert_eq!((&mut left).count(), 4 - stop);
            let mut all = walk.passed;
            all += left.passed;
            let told = "Not sent, as it can't be: 2 links, 2 empty folders, 1 pipe or device.";
            assert_eq!(all.told().unwrap(), told);
        }
        std::fs::remove_dir_all(at("a/b")).unwrap();
        std::fs::remove_dir_all(at("a/z")).unwrap();
        std::fs::remove_dir(at("a/empty")).unwrap();
        let mut walk = Sources::new(&[at("a")], None).unwrap();
        assert_eq!(((&mut walk).count(), walk.passed.told()), (1, None));
    }

    /// A drive inside of what was picked is waited for as well, not taken for an
    /// empty folder. If nobody waits, both users hear of it.
    #[cfg(unix)]
    #[test]
    fn a_drive_in_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let at = |path: &str| dir.path().canonicalize().unwrap().join(path);
        std::fs::create_dir_all(at("a/nas/photos")).unwrap();
        for path in ["a/1", "a/nas.drive", "a/nas/2", "a/nas/photos/3", "a/z"] {
            std::fs::write(at(path), path).unwrap();
        }
        let picked = [at("a")];
        let mut walk = Sources::new(&picked, None).unwrap();
        let place = |walk: &mut Sources| walk.find().unwrap().unwrap().1;
        assert!(walk.drives.all().is_empty());
        place(&mut walk);
        let (inside, deeper) = (place(&mut walk), place(&mut walk));
        assert_eq!(inside.below, Path::new("nas/2"));
        assert_eq!(walk.drives.waited(), [at("a/nas")]);
        let drives = walk.drives;
        std::fs::rename(at("a/nas"), at("a/away")).unwrap();
        std::fs::create_dir(at("a/nas")).unwrap();
        for from in [None, Some(&inside), Some(&deeper)] {
            for lenient in [None, Some(false), Some(true)] {
                let mut walk = Sources::new(&picked, from).unwrap();
                (walk.drives, walk.lenient) = (drives.clone(), lenient);
                let all: Result<Vec<_>> = walk.collect();
                if lenient != Some(true) {
                    assert!(matches!(all, Err(Error::Away(on)) if on == at("a/nas")));
                    continue;
                }
                let all: Vec<_> = all.unwrap().into_iter().map(|f| f.rel).collect();
                let told = from.map_or(Path::new("nas"), |from| &from.below);
                let told = all
                    .iter()
                    .filter(|f| Path::new(f) == Path::new("a").join(told));
                assert_eq!((told.count(), all.last().unwrap().as_str()), (1, "a/z"));
            }
        }
    }

    /// Whichever file it goes on from, the same ones follow under the same
    /// names, and as many in each part as fit.
    #[test]
    fn it_goes_on_from_every_file() {
        let dir = tempfile::tempdir().unwrap();
        let make = |path: &str| {
            let at = dir.path().join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, path).unwrap();
        };
        for f in ["a/B/x", "a/B.txt", "a/b/1", "a/b/2", "a/B0", "a/c/d/e", "z"] {
            make(f);
        }
        std::fs::create_dir(dir.path().join("a/empty")).unwrap();
        make("other/a/b");
        let picked = ["z", "a", "a/b", "other/a", "a/B0", "z"].map(|p| dir.path().join(p));
        let names = |all: &[SourceFile]| -> Vec<_> {
            let name = |f: &SourceFile| (f.path.clone(), f.rel.clone());
            all.iter().map(name).collect()
        };
        let all = names(&collect_sources(&picked).unwrap());
        assert_eq!(all.len(), 11);
        for room in [0, 2 * listed("other"), 1 << 20] {
            let mut walk = Sources::new(&picked, None).unwrap();
            let mut done = 0;
            loop {
                let found = walk.part(room, u64::MAX).unwrap();
                done += found.files.len();
                assert!(room == 0 || done > 1);
                let Some(more) = found.more else { break };
                let left = Sources::new(&picked, Some(&more)).unwrap();
                let left: Vec<_> = left.map(|f| f.unwrap()).collect();
                assert_eq!(names(&left), all[done..], "from {more:?}");
            }
            assert_eq!(done, all.len());
        }
        let sizes = Sources::new(&picked, None)
            .unwrap()
            .part(1 << 20, 3)
            .unwrap();
        assert_eq!(sizes.files.iter().map(|f| f.1).sum::<u64>(), 1 + 5 + 7);
    }

    /// The one it goes on from is always there, so that someone gets to know
    /// that it's gone.
    #[test]
    fn it_goes_on_where_a_file_was() {
        let make = |dir: &Path| {
            for f in ["a/1", "a/2/3", "a/2/4", "a/5"] {
                let at = dir.join(f);
                std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                std::fs::write(at, f).unwrap();
            }
            [dir.join("a")]
        };
        for (n, gone) in ["a/1", "a/2/3", "a/2/4", "a/5"].into_iter().enumerate() {
            for all in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let picked = make(dir.path());
                let mut walk = Sources::new(&picked, None).unwrap();
                let place = (0..=n).map(|_| walk.find().unwrap().unwrap().1).last();
                let at = dir.path().join(gone);
                std::fs::remove_file(&at).unwrap();
                if all && n == 2 {
                    std::fs::remove_dir_all(at.parent().unwrap()).unwrap();
                } else if all {
                    std::fs::create_dir(&at).unwrap();
                    std::fs::write(at.join("other"), "").unwrap();
                }
                let left = Sources::new(&picked, place.as_ref()).unwrap();
                let left: Vec<_> = left.map(|f| f.unwrap().rel).collect();
                assert_eq!(left[0], gone);
                assert_eq!(left.len(), 4 - n, "{left:?}");
            }
        }
        assert!(Sources::new(&["/nowhere/a".into()], None)
            .unwrap()
            .next()
            .unwrap()
            .is_err());
    }
}
