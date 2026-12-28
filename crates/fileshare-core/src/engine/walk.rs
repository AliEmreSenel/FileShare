//! Goes through what someone picked to send, one file after the other: there can be millions.

use super::{fsio::as_it_waits, list::Entry};
use crate::{
    drives::{self, Drives},
    manifest::{sent_name, unreadable, Names, MAX_PATH_BYTES},
    store::path::One,
    Error, Result,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsString,
    fs::Metadata,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::Arc,
};

/// What's in the folders, and isn't sent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Passed {
    links: u64,
    /// Neither files nor folders.
    others: u64,
    empty: u64,
    /// Too deep down for any device.
    deep: u64,
    /// Can't be read. And the first of them, and why.
    closed: u64,
    first: Option<String>,
}

impl Passed {
    fn closed(&mut self, path: &Path, e: &io::Error) {
        self.closed += 1;
        self.first.get_or_insert_with(|| unreadable(path, e));
    }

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
            (
                self.closed,
                "file or folder that can't be read",
                "files or folders that can't be read",
            ),
        ];
        let some = all.into_iter().filter(|(n, ..)| *n > 0);
        let some = some.map(|(n, one, more)| format!("{n} {}", if n == 1 { one } else { more }));
        let some: Vec<_> = some.collect();
        let why = self
            .first
            .iter()
            .map(|why| format!(" ({why})"))
            .collect::<String>();
        (!some.is_empty()).then(|| format!("Not sent, as it can't be: {}{why}.", some.join(", ")))
    }
}

struct Folder {
    path: PathBuf,
    rel: String,
    disk: Option<u64>,
    /// What each is sent as, and what it's called here if that's something else.
    left: std::vec::IntoIter<(String, Option<OsString>, bool)>,
    /// What's known already of files that come next.
    metas: HashMap<PathBuf, io::Result<Metadata>>,
}

/// In the order of a [`List`](super::list::List).
#[derive(Default)]
pub struct Walk {
    picked: std::vec::IntoIter<(String, PathBuf)>,
    /// Folders it's in, from the outside in.
    open: Vec<Folder>,
    pub passed: Passed,
    /// Where what was picked is, by the name it's sent under. Also of what's in there and is sent
    /// under another name than it has.
    pub real: BTreeMap<String, One>,
    /// Nobody waits for what isn't there.
    pub anyway: bool,
    pub drives: Arc<Drives>,
}

/// Where a file is that's sent as `path`: see [`Walk::real`].
pub fn real(all: &BTreeMap<String, One>, path: &str) -> Option<PathBuf> {
    let ends = path
        .char_indices()
        .filter(|(_, c)| *c == '/')
        .map(|(i, _)| i);
    let mut ends: Vec<_> = ends.chain([path.len()]).collect();
    ends.reverse();
    let mut found = ends.into_iter().filter_map(|end| {
        let mut at = all.get(&path[..end])?.0.clone();
        path[end..]
            .split('/')
            .skip(1)
            .for_each(|part| at.push(part));
        Some(at)
    });
    found.next()
}

impl Walk {
    pub fn new(paths: &[PathBuf]) -> Result<Self> {
        let (mut names, mut once) = (Names::new(), HashSet::new());
        let mut picked = Vec::new();
        for path in paths.iter().filter(|p| once.insert(*p)) {
            let name = path.file_name();
            let name = name
                .ok_or_else(|| Error::Other(format!("{} has no name to send.", path.display())))?;
            picked.push((sent_name(name, &mut names), path.clone()));
        }
        picked.sort_unstable();
        Ok(Self {
            real: picked
                .iter()
                .map(|(name, at)| (name.clone(), One(at.clone())))
                .collect(),
            picked: picked.into_iter(),
            ..Self::default()
        })
    }

    /// The next one, and where it is.
    pub fn next_file(&mut self) -> Result<Option<(Entry, PathBuf)>> {
        loop {
            let Some(folder) = self.open.last_mut() else {
                let Some((rel, path)) = self.picked.next() else {
                    return Ok(None);
                };
                if let Some(file) = self.enter_picked(rel, path)? {
                    return Ok(Some(file));
                }
                continue;
            };
            let Some((name, other, is_folder)) = folder.left.next() else {
                self.open.pop();
                continue;
            };
            let rel = format!("{}/{name}", folder.rel);
            let path = folder.path.join(other.as_deref().unwrap_or(name.as_ref()));
            if other.is_some() {
                self.real.insert(rel.clone(), One(path.clone()));
            }
            if is_folder {
                self.enter(rel, path)?;
                continue;
            }
            if rel.len() > MAX_PATH_BYTES {
                self.passed.deep += 1;
                continue;
            }
            match folder.meta(&path) {
                Ok(meta) => return Ok(Some((entry(rel, &meta), path))),
                // Deleted just now.
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => self.cannot(path, e)?,
            }
        }
    }

    /// All that's left at once, for those who don't send millions.
    pub fn rest(&mut self) -> Result<Vec<(Entry, PathBuf)>> {
        std::iter::from_fn(|| self.next_file().transpose()).collect()
    }

    fn enter_picked(&mut self, rel: String, path: PathBuf) -> Result<Option<(Entry, PathBuf)>> {
        match self.drives.away(&path) {
            Some(at) if !self.anyway => return Err(Error::Away(at)),
            Some(_) => return Ok(None),
            None => {}
        }
        match std::fs::metadata(&path) {
            Ok(meta) if meta.is_file() => return Ok(Some((entry(rel, &meta), path))),
            Ok(meta) if meta.is_dir() => self.enter(rel, path)?,
            // A pipe would keep whoever opens it waiting, and a device never end.
            Ok(_) => {
                let why = format!("{} isn't a file or a folder.", path.display());
                return Err(Error::Other(why));
            }
            Err(e) if self.anyway => self.passed.closed(&path, &e),
            Err(e) => return Err(Error::Unreadable(path, e)),
        }
        Ok(None)
    }

    fn enter(&mut self, rel: String, path: PathBuf) -> Result<()> {
        // It may be a drive of its own.
        if self.drives.is_left(&path) {
            return match self.anyway {
                true => Ok(()),
                false => Err(Error::Away(path)),
            };
        }
        let folder = match self.read(rel, path.clone()) {
            Ok(folder) => folder,
            Err(e) => return self.cannot(path, e),
        };
        let within = self.open.last();
        if within.is_some_and(|within| within.disk != folder.disk) {
            self.drives.add([folder.path.clone()]);
        }
        self.open.push(folder);
        Ok(())
    }

    /// If it's only this one, the others are sent without it.
    fn cannot(&mut self, path: PathBuf, e: io::Error) -> Result<()> {
        let only = matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound);
        if !only && !self.anyway || self.open.is_empty() {
            return Err(Error::Unreadable(path, e));
        }
        self.passed.closed(&path, &e);
        Ok(())
    }

    fn read(&mut self, rel: String, path: PathBuf) -> io::Result<Folder> {
        let (mut all, mut others) = (Vec::new(), 0);
        for e in std::fs::read_dir(&path)? {
            let e = e?;
            let kind = e.file_type()?;
            // A link may lead anywhere, and whoever opens a pipe waits.
            match kind.is_dir() || kind.is_file() {
                true => all.push((e.file_name(), kind.is_dir())),
                false if kind.is_symlink() => {
                    (self.passed.links, others) = (self.passed.links + 1, 1)
                }
                false => (self.passed.others, others) = (self.passed.others + 1, 1),
            }
        }
        self.passed.empty += u64::from(all.is_empty() && others == 0);
        all.sort_unstable();
        let mut names = Names::new();
        let sent = all.into_iter().map(|(name, folder)| {
            let sent = sent_name(&name, &mut names);
            let other = (name != *sent).then_some(name);
            (sent, other, folder)
        });
        let mut left: Vec<_> = sent.collect();
        left.sort_unstable();
        Ok(Folder {
            disk: drives::disk(&path),
            path,
            rel,
            left: left.into_iter(),
            metas: HashMap::new(),
        })
    }
}

impl Folder {
    /// On a network drive it takes hardly longer to ask about those next to it as well.
    fn meta(&mut self, path: &Path) -> io::Result<Metadata> {
        if let Some(meta) = self.metas.remove(path) {
            return meta;
        }
        let next = self
            .left
            .as_slice()
            .iter()
            .filter(|(.., folder)| !folder)
            .take(1023);
        let next =
            next.map(|(name, other, _)| self.path.join(other.as_deref().unwrap_or(name.as_ref())));
        let all: Vec<_> = [path.into()].into_iter().chain(next).collect();
        let metas = as_it_waits(&all, |p: &PathBuf| std::fs::metadata(p));
        self.metas.extend(all.into_iter().zip(metas));
        self.metas
            .remove(path)
            .unwrap_or_else(|| std::fs::metadata(path))
    }
}

pub fn mtime(meta: &Metadata) -> Option<i64> {
    let at = meta.modified().ok()?;
    let at = at.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(at.as_secs() as i64)
}

/// Whether it's still what was received, as far as that shows.
pub fn is_same(is: &Metadata, was: &Entry) -> bool {
    // Some disks only know every other second.
    let near = |(a, b): (i64, i64)| a.abs_diff(b) <= 2;
    is.len() == was.size && mtime(is).zip(was.mtime).is_none_or(near)
}

pub fn entry(path: String, meta: &Metadata) -> Entry {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let mode = None;
    Entry {
        path,
        size: meta.len(),
        mtime: mtime(meta),
        mode,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{super::list::List, *};

    #[test]
    fn everything_picked_is_listed_in_order_and_found_again() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let at = |p: &str| dir.path().join(p);
        let odd = OsString::from_vec(b"b\xff".to_vec());
        for p in [
            "one/a/2",
            "one/a/1",
            "one/a!",
            "one/B",
            "one/b",
            "two/one/x",
            "one/c:d/y",
        ] {
            std::fs::create_dir_all(at(p).parent().unwrap()).unwrap();
            std::fs::write(at(p), p).unwrap();
        }
        std::fs::create_dir(at("one/empty")).unwrap();
        std::fs::create_dir(at("one").join(&odd)).unwrap();
        std::fs::write(at("one").join(&odd).join("z"), "z").unwrap();
        std::os::unix::fs::symlink("nowhere", at("one/link")).unwrap();
        let picked = [at("two/one"), at("one"), at("one"), at("one/b")];
        let mut walk = Walk::new(&picked).unwrap();
        let mut list = List::new(at("list")).unwrap();
        let mut found = Vec::new();
        while let Some((entry, path)) = walk.next_file().unwrap() {
            found.push((entry.path.clone(), path));
            list.push(entry).unwrap();
        }
        list.save().unwrap();
        assert_eq!(list.files(), found.len() as u64);
        for (n, (sent, path)) in found.iter().enumerate() {
            assert_eq!(list.get(n as u64).unwrap().entry.path, *sent);
            assert_eq!(real(&walk.real, sent).as_ref(), Some(path));
        }
        let names: Vec<_> = found.iter().map(|f| &*f.0).collect();
        let expected = [
            "b",
            "one/x",
            "one (1)/B",
            "one (1)/a/1",
            "one (1)/a/2",
            "one (1)/a!",
            "one (1)/b (1)",
            "one (1)/b\u{fffd}/z",
            "one (1)/c_d/y",
        ];
        assert_eq!(names, expected);
        let told = walk.passed.told().unwrap();
        assert_eq!(told, "Not sent, as it can't be: 1 link, 1 empty folder.");
    }
}
