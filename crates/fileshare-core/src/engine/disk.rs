//! A disk that fails, for tests: what was written isn't there for good until
//! the disk was asked to keep it, and it may answer that it couldn't.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Condvar, Mutex, MutexGuard,
    },
};

#[derive(Debug, Default)]
struct Disk {
    /// What was written of each file since it was safe: where, and how much.
    written: BTreeMap<PathBuf, BTreeSet<(u64, usize)>>,
    /// Files that moved, from where to where, and may still turn up there again.
    moved: Vec<(PathBuf, PathBuf)>,
    /// Nothing can be written to it.
    fails: bool,
    /// Nothing more fits on it.
    full: bool,
    /// How often it was pulled out: what was open then fails from there on.
    pulled: usize,
    /// How often it lost something.
    lost: usize,
    /// Files of which it lost something, and hasn't said so.
    owes: BTreeSet<PathBuf>,
    /// It doesn't take a file with this name.
    barred: Option<String>,
    /// It finds no room for the next file that it's to write. Only who has it do
    /// that hears of it.
    drops: bool,
}

thread_local! {
    /// By the folder that's on it.
    static DISKS: RefCell<BTreeMap<PathBuf, Disk>> = RefCell::default();
    /// How much is locked that others need.
    static LOCKED: Cell<usize> = const { Cell::new(0) };
    /// What happens meanwhile, and how many places come before that.
    static MEANWHILE: RefCell<Option<(usize, Other)>> = RefCell::default();
}

type Other = Box<dyn FnOnce()>;

/// Do `what`, and have the other thing happen in the middle of it: at this one
/// of the places at which it asks for what others need too, or for the disk. If
/// there aren't as many, afterwards. Says whether it was in the middle.
pub fn meanwhile(place: usize, other: Other, what: impl FnOnce()) -> bool {
    /// Also if it dies.
    struct Over;
    impl Drop for Over {
        fn drop(&mut self) {
            MEANWHILE.take();
        }
    }
    let _over = Over;
    MEANWHILE.set(Some((place, other)));
    what();
    let after = MEANWHILE.take();
    let amid = after.is_none();
    after.into_iter().for_each(|(_, other)| other());
    amid
}

/// This is such a place.
fn others() {
    match MEANWHILE.take() {
        Some((0, other)) => other(),
        next => MEANWHILE.set(next.map(|(n, other)| (n - 1, other))),
    }
}

/// Nobody may wait for the disk while they have this.
pub struct Locked<T>(Mutex<T>);
pub struct Guard<'a, T>(MutexGuard<'a, T>);

impl<T> Locked<T> {
    pub fn new(what: T) -> Self {
        Self(Mutex::new(what))
    }

    pub fn lock(&self) -> Result<Guard<'_, T>, String> {
        others();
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

/// Folders on a disk that doesn't answer, whoever asks.
static HANGS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static ANSWERS: Condvar = Condvar::new();

/// What's in this folder can't be read or written as long as this is kept.
pub struct Hangs(PathBuf);

impl Hangs {
    pub fn new(dir: &Path) -> Self {
        HANGS.lock().unwrap().push(dir.into());
        Self(dir.into())
    }
}

impl Drop for Hangs {
    fn drop(&mut self) {
        HANGS.lock().unwrap().retain(|dir| *dir != self.0);
        ANSWERS.notify_all();
    }
}

/// Wait until it does.
pub fn answers(at: &Path) {
    let hangs = |all: &mut Vec<PathBuf>| all.iter().any(|dir| at.starts_with(dir));
    drop(ANSWERS.wait_while(HANGS.lock().unwrap(), hangs).unwrap());
}

/// What hangs if only looking for what's there does.
pub fn listed(at: &Path) -> PathBuf {
    let within = at.strip_prefix("/").unwrap_or(at);
    Path::new("listed").join(within)
}

/// Something's about to be asked of a disk that may take its time.
pub fn waits() {
    assert_eq!(LOCKED.get(), 0, "all wait for the disk");
    others();
}

/// But at the end nothing else is left to do.
pub fn may_wait<R>(what: impl FnOnce() -> R) -> R {
    struct Again(usize);
    impl Drop for Again {
        fn drop(&mut self) {
            LOCKED.set(self.0);
        }
    }
    let _again = Again(LOCKED.replace(0));
    what()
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

pub fn matters(at: &Path) -> bool {
    on(at, |_| ()).is_some()
}

pub fn wrote(at: &Path, off: u64, len: usize) {
    on(at, |d| {
        d.written.entry(at.into()).or_default().insert((off, len))
    });
}

/// Whether a file can be written. If not, what wasn't safe of it is gone too:
/// it may never say so again.
pub fn works(at: &Path) -> io::Result<()> {
    let done = on(at, |d| match (d.fails, d.full) {
        (true, _) => {
            if let Some(written) = d.written.remove(at) {
                d.lost += 1;
                lose(at, written);
            }
            Err(io::Error::other("the disk failed"))
        }
        (_, true) => Err(io::ErrorKind::StorageFull.into()),
        _ => Ok(()),
    });
    done.unwrap_or(Ok(()))
}

/// Whether a file can be read.
pub fn reads(at: &Path) -> io::Result<()> {
    match on(at, |d| d.fails) {
        Some(true) => Err(io::Error::other("the disk failed")),
        _ => Ok(()),
    }
}

/// What's written to a file is to get to the disk now.
pub fn handed_over(at: &Path) -> io::Result<()> {
    let done = on(at, |d| {
        let written = d.written.remove(at).filter(|_| d.drops);
        let Some(written) = written else {
            return Ok(());
        };
        d.drops = false;
        lose(at, written);
        Err(io::Error::other("the disk is damaged"))
    });
    done.unwrap_or(Ok(()))
}

/// It loses the next file that it's to write, or no longer.
pub fn drop_next(dir: &Path) {
    on(dir, |d| d.drops = !d.drops);
}

/// A file is to be kept as it is. If some of it was lost, that's only said once,
/// and only to who had it open.
pub fn synced(at: &Path, open: Option<&Since>) -> io::Result<()> {
    handed_over(at)?;
    let had = open.is_some_and(|since| since.lost());
    let done = on(at, |d| {
        d.written.remove(at);
        match d.owes.remove(at) && had {
            true => Err(io::Error::other("the disk had failed")),
            false => Ok(()),
        }
    });
    done.unwrap_or(Ok(()))
}

/// The disk since then: it says if it lost something. What was opened then only
/// works until it's pulled out.
#[derive(Debug)]
pub struct Since {
    at: PathBuf,
    /// How much was lost before, or it has said already.
    lost: AtomicUsize,
    pulled: usize,
}

pub fn since(at: &Path) -> Option<Since> {
    on(at, |d| Since {
        at: at.into(),
        lost: d.lost.into(),
        pulled: d.pulled,
    })
}

impl Since {
    pub fn lost(&self) -> bool {
        let now = on(&self.at, |d| (d.lost, d.pulled));
        now.is_some_and(|now| now != (self.lost.load(SeqCst), self.pulled))
    }

    pub fn works(&self) -> io::Result<()> {
        match on(&self.at, |d| d.pulled == self.pulled) {
            Some(false) => Err(io::Error::other("the disk is gone")),
            _ => Ok(()),
        }
    }

    /// All that's on it is to be kept as it is. Whether that worked, and nothing
    /// was lost before, which it says once. If it was pulled out there's nothing
    /// left that could go wrong.
    pub fn all_synced(&self) -> bool {
        if self.works().is_err() {
            return true;
        }
        let done = on(&self.at, |d| match (d.fails, d.full) {
            (true, _) => {
                for (at, written) in std::mem::take(&mut d.written) {
                    d.lost += 1;
                    lose(&at, written);
                }
                false
            }
            (_, true) => false,
            _ => {
                d.written.clear();
                true
            }
        });
        let lost = on(&self.at, |d| self.lost.swap(d.lost, SeqCst) != d.lost);
        done.unwrap_or(true) && lost != Some(true)
    }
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

/// Someone pulls it out: what's on it is somewhere else from now on, without
/// what wasn't safe.
pub fn pull(dir: &Path, away: &Path) {
    power_cut(dir);
    on(dir, |d| d.pulled += 1);
    std::fs::rename(dir, away).unwrap();
}

/// It fails from now on, or no longer. By then it has lost what it was given
/// before, and nobody has heard of it.
pub fn fail(dir: &Path) {
    on(dir, |d| {
        d.fails = !d.fails;
        if d.fails {
            return;
        }
        for (at, written) in std::mem::take(&mut d.written) {
            d.lost += 1;
            lose(&at, written);
            d.owes.insert(at);
        }
    });
}

/// It's full from now on, or no longer.
pub fn fill(dir: &Path) {
    on(dir, |d| d.full = !d.full);
}

/// It doesn't take a file with this name from now on, or does again.
pub fn bar(dir: &Path, name: &str) {
    on(dir, |d| d.barred = d.barred.is_none().then(|| name.into()));
}

/// Whether it takes a file with this name.
pub fn takes(at: &Path) -> io::Result<()> {
    let name = at.file_name().and_then(|n| n.to_str());
    match on(at, |d| name.is_some() && d.barred.as_deref() == name) {
        Some(true) => Err(io::ErrorKind::InvalidFilename.into()),
        _ => Ok(()),
    }
}

/// Whether something's wrong with it.
pub fn trouble(dir: &Path) -> bool {
    on(dir, |d| d.fails || d.full || d.drops || d.barred.is_some()).unwrap_or(false)
}

/// Whether it lost something that nobody can know of yet.
pub fn has_lost(dir: &Path) -> bool {
    on(dir, |d| !d.owes.is_empty()).unwrap_or(false)
}

/// Someone else deletes all of this.
pub fn delete(what: &Path) {
    on(what, |d| d.written.retain(|at, _| !at.starts_with(what)));
    match what.is_dir() {
        true => std::fs::remove_dir_all(what).unwrap(),
        false => std::fs::remove_file(what).unwrap(),
    }
}

/// All that wasn't safe is gone.
pub fn power_cut(dir: &Path) {
    on(dir, |d| {
        let new = Disk {
            pulled: d.pulled,
            lost: d.lost,
            fails: d.fails,
            full: d.full,
            drops: d.drops,
            barred: d.barred.take(),
            ..Disk::default()
        };
        let d = std::mem::replace(d, new);
        d.written.into_iter().for_each(|(at, what)| lose(&at, what));
        for (from, to) in d.moved.into_iter().rev().filter(|(_, to)| to.exists()) {
            std::fs::create_dir_all(from.parent().unwrap()).unwrap();
            std::fs::rename(to, from).unwrap();
        }
    });
}

/// Nothing gets lost of a file that was deleted.
pub fn tidy(dir: &Path) {
    on(dir, |d| {
        d.written.retain(|at, _| at.exists());
        d.owes.retain(|at| at.exists());
    });
}

/// What could still get lost, in words.
pub fn state(dir: &Path) -> String {
    let state = |d: &mut Disk| {
        let barred = d.barred.as_ref().map_or("", |_| " barred");
        let drops = if d.drops { " drops" } else { "" };
        let bad = format!("{} {}{barred}{drops}", d.fails, d.full);
        format!(" {:?} {:?} {:?} {bad}", d.written, d.owes, d.moved)
    };
    on(dir, state).unwrap_or_default()
}

fn lose(at: &Path, written: BTreeSet<(u64, usize)>) {
    // Someone may have deleted it.
    let Ok(file) = File::options().write(true).open(at) else {
        return;
    };
    for (off, len) in written {
        file.write_all_at(&vec![0; len], off).unwrap();
    }
}
