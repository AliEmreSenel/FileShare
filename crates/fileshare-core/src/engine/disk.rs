//! A disk that fails, for tests: what was written isn't there for good until
//! the disk was asked to keep it, and it may answer that it couldn't.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

#[derive(Debug, Default)]
struct Disk {
    /// What was written of each file since it was safe: where, and how much.
    written: BTreeMap<PathBuf, BTreeSet<(u64, usize)>>,
    /// Files that moved, from where to where, and may still turn up there again.
    moved: Vec<(PathBuf, PathBuf)>,
    /// The next file that's to be kept won't be.
    fails: bool,
}

thread_local! {
    /// By the folder that's on it.
    static DISKS: RefCell<BTreeMap<PathBuf, Disk>> = RefCell::default();
    /// How much is locked that others need.
    static LOCKED: Cell<usize> = const { Cell::new(0) };
}

/// Nobody may wait for the disk while they have this.
pub struct Locked<T>(Mutex<T>);
pub struct Guard<'a, T>(MutexGuard<'a, T>);

impl<T> Locked<T> {
    pub fn new(what: T) -> Self {
        Self(Mutex::new(what))
    }

    pub fn lock(&self) -> Result<Guard<'_, T>, String> {
        let guard = self.0.lock().map_err(|e| e.to_string())?;
        LOCKED.set(LOCKED.get() + 1);
        Ok(Guard(guard))
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        LOCKED.set(LOCKED.get() - 1);
    }
}

impl<T> std::ops::Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> std::ops::DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

/// Something's about to be asked of a disk that may take its time.
pub fn waits() {
    assert_eq!(LOCKED.get(), 0, "all wait for the disk");
}

/// But at the end nothing else is left to do.
pub fn may_wait<R>(what: impl FnOnce() -> R) -> R {
    let locked = LOCKED.replace(0);
    let done = what();
    LOCKED.set(locked);
    done
}

/// The one this is on, if it's one of these.
fn on<R>(at: &Path, what: impl FnOnce(&mut Disk) -> R) -> Option<R> {
    DISKS.with_borrow_mut(|disks| {
        let disk = disks.iter_mut().find(|(dir, _)| at.starts_with(dir));
        disk.map(|(_, disk)| what(disk))
    })
}

/// What's in this folder is on a disk like that from now on. Nothing on it can
/// get lost yet.
pub fn put(dir: &Path) {
    DISKS.with_borrow_mut(|disks| _ = disks.insert(dir.into(), Disk::default()))
}

pub fn wrote(at: &Path, off: u64, len: usize) {
    on(at, |d| {
        d.written.entry(at.into()).or_default().insert((off, len))
    });
}

/// A file is to be kept as it is.
pub fn synced(at: &Path) -> io::Result<()> {
    let done = on(at, |d| match d.written.remove(at) {
        Some(written) if std::mem::take(&mut d.fails) => {
            lose(at, written);
            Err(io::Error::other("the disk failed"))
        }
        _ => Ok(()),
    });
    done.unwrap_or(Ok(()))
}

pub fn moved(from: &Path, to: &Path) {
    on(from, |d| {
        let safe = !d.written.contains_key(from);
        assert!(safe, "{} moved before it was safe", from.display());
        d.moved.push((from.into(), to.into()));
    });
}

pub fn dir_synced(dir: &Path) {
    on(dir, |d| d.moved.retain(|(_, to)| to.parent() != Some(dir)));
}

/// The next time something is to be kept, that fails.
pub fn fail_next(dir: &Path) {
    on(dir, |d| d.fails = true);
}

pub fn fails(dir: &Path) -> bool {
    on(dir, |d| d.fails).unwrap_or(false)
}

/// All that wasn't safe is gone.
pub fn power_cut(dir: &Path) {
    on(dir, |d| {
        let d = std::mem::take(d);
        d.written.into_iter().for_each(|(at, what)| lose(&at, what));
        for (from, to) in d.moved.into_iter().rev().filter(|(_, to)| to.exists()) {
            std::fs::create_dir_all(from.parent().unwrap()).unwrap();
            std::fs::rename(to, from).unwrap();
        }
    });
}

/// What could still get lost, in words.
pub fn state(dir: &Path) -> String {
    on(dir, |d| format!(" {d:?}")).unwrap_or_default()
}

fn lose(at: &Path, written: BTreeSet<(u64, usize)>) {
    // Someone may have deleted it.
    let Ok(file) = File::options().write(true).open(at) else {
        return;
    };
    for (off, len) in written {
        super::fsio::write_at(&file, &vec![0; len], off).unwrap();
    }
}
