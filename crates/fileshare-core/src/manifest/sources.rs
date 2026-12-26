//! The files of a send, found one after the other: there can be millions.

use super::{not_sendable, sent_name, Names};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    ffi::OsString,
    path::{Path, PathBuf},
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
    /// It's about this one only: it isn't what was offered any more, or nobody
    /// lets us read it.
    Itself,
    /// The place that all are in isn't there.
    Away,
    /// It may help to wait.
    Else,
}

impl Unread {
    /// Asks the disk, where `place` is what they're all in.
    pub fn of(place: &Path, path: &Path, e: &std::io::Error) -> Self {
        use std::io::ErrorKind::*;
        let gone = || !place.as_os_str().is_empty() && !place.exists();
        // One may be closed to us, or all are.
        let open = || !place.is_dir() || std::fs::read_dir(place).is_ok();
        match e.kind() {
            UnexpectedEof | IsADirectory | NotADirectory => Self::Itself,
            NotFound if path.parent().is_some_and(|dir| dir.exists()) => Self::Itself,
            NotFound if gone() => Self::Away,
            NotFound => Self::Itself,
            PermissionDenied if open() => Self::Itself,
            _ if in_use(e) => Self::Itself,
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

/// Goes through them, in an order that stays the same.
#[derive(Default)]
pub struct Sources {
    picked: std::vec::IntoIter<(usize, PathBuf, String)>,
    /// Folders it's in, from the outside in.
    open: Vec<Folder>,
    /// Which of the picked ones it's at.
    at: (usize, PathBuf),
    /// Found, and not taken yet.
    next: Option<(SourceFile, Place)>,
    /// Go past what can't be read.
    pub lenient: bool,
}

struct Folder {
    path: PathBuf,
    rel: String,
    left: std::vec::IntoIter<(OsString, bool)>,
    names: Names,
}

impl Folder {
    fn open(path: PathBuf, rel: String) -> std::io::Result<Self> {
        let mut left = Vec::new();
        for e in std::fs::read_dir(&path)? {
            let e = e?;
            let ft = e.file_type()?;
            // Symlinks and specials are skipped deliberately.
            if ft.is_dir() || ft.is_file() {
                left.push((e.file_name(), ft.is_dir()));
            }
        }
        left.sort_unstable();
        Ok(Self {
            path,
            rel,
            left: left.into_iter(),
            names: Names::new(),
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
        let mut all = Self {
            picked: picked.into_iter(),
            ..Self::default()
        };
        if let Some(from) = from {
            all.go_to(from)?;
        }
        Ok(all)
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
        let first = Folder::open(path.clone(), rel.clone());
        self.open.push(first.map_err(|e| not_sendable(&root, e))?);
        // Whether all folders on the way are still there.
        let mut there = true;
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
            if there {
                match Folder::open(path.clone(), rel.clone()) {
                    Ok(f) => self.open.push(f),
                    Err(e) if Unread::of(&root, &path, &e) == Unread::Itself => there = false,
                    Err(e) => return Err(not_sendable(&path, e)),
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

    /// The next ones: as many as an offer has `room` for, and with no more
    /// than so many bytes, but at least one.
    pub fn part(&mut self, room: usize, most: u64) -> Result<Found> {
        let (mut list, mut bytes) = (0, 0u64);
        let mut found = Found::default();
        while let Some((file, place)) = self.find()? {
            let size = std::fs::metadata(&file.path).map_or(0, |m| m.len());
            list += listed(&file.rel);
            bytes = bytes.saturating_add(size);
            if !found.files.is_empty() && (list > room || bytes > most) {
                found.more = Some(place.clone());
                self.next = Some((file, place));
                break;
            }
            found.files.push((file, size));
        }
        Ok(found)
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
        if let Some(next) = self.next.take() {
            return Ok(Some(next));
        }
        loop {
            let (path, rel, dir) = match self.open.last_mut() {
                Some(folder) => match folder.next() {
                    Some(next) => next,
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
                    let (dir, file) = match std::fs::metadata(&path) {
                        Ok(meta) => (meta.is_dir(), meta.is_file()),
                        // Listed, for both users to know that it's gone.
                        Err(_) if self.lenient => (false, true),
                        Err(e) => return Err(not_sendable(&path, e)),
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
            if !dir {
                return Ok(Some(self.file(path, rel)));
            }
            match Folder::open(path.clone(), rel.clone()) {
                Ok(f) => self.open.push(f),
                // Listed like a file, for both users to know of it.
                Err(e) if self.lenient && Unread::of(&self.at.1, &path, &e) == Unread::Itself => {
                    return Ok(Some(self.file(path, rel)));
                }
                Err(e) => return Err(not_sendable(&path, e)),
            }
        }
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
            .part(1 << 20, 13)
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
