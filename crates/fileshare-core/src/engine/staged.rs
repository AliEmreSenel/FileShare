//! Received files on their way to their place. A chunk is *here* once it's
//! written, but *safe* only once the disk said so. Until then it's gone with a
//! power cut, or a drive that's pulled out. And a disk that couldn't write it
//! after all says so only once.

use super::{
    activity::{meter, Io},
    fsio,
    volume::{self, Volume},
};
use crate::{
    drives::Drives,
    manifest::{self, Hash, TransferId},
    store::{Bitmap, StateStore},
};
use std::{
    collections::BTreeSet,
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
};

/// A chunk, and where it is in its file.
pub(super) struct Span {
    pub index: u64,
    pub at: u64,
    pub len: u32,
    pub hash: Hash,
}

impl Span {
    /// Whether it's in this file, as far as that can be read.
    pub fn is_in(&self, file: &File, buf: &mut Vec<u8>) -> io::Result<bool> {
        buf.resize(self.len as usize, 0);
        let read = fsio::read_at(file, buf, self.at);
        meter().add(Io::DiskRead, buf.len());
        match read {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            read => read.map(|()| manifest::chunk_hash(buf) == self.hash),
        }
    }
}

/// What those who write a transfer's files have to know of it.
#[derive(Default)]
pub(super) struct Staging {
    /// It's over, and all that was here of it is deleted.
    pub over: AtomicBool,
    /// Its folder has been made. If that isn't there, neither is what was in
    /// it: it's not to be made again before that's settled.
    pub made: AtomicBool,
    /// The same for the one that's in.
    pub there: AtomicBool,
    pub drives: Arc<Drives>,
    /// What its files are on, while one of them needs that.
    pub volume: Mutex<Weak<Volume>>,
}

impl Staging {
    pub fn on(drives: &Arc<Drives>) -> Arc<Self> {
        Arc::new(Self {
            drives: drives.clone(),
            ..Self::default()
        })
    }

    fn volume(&self, dir: &Path) -> Option<Arc<Volume>> {
        let mut last = self.volume.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(volume) = last.upgrade().filter(|v| v.works()) {
            return Some(volume);
        }
        let new = Arc::new(Volume::of(dir)?);
        *last = Arc::downgrade(&new);
        Some(new)
    }
}

/// What there is of a transfer on the disk it's received on.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// Whether its folder is there, and the one that's in, on its drive.
    pub folder: bool,
    pub within: bool,
    /// Files that aren't in their place yet.
    pub parts: BTreeSet<u32>,
    /// Those that were, and aren't any more. It's only looked at if they go on
    /// `without` what's away.
    pub moved: Vec<u32>,
    pub without: bool,
}

/// What a file is called until it has its place. All parts of a transfer have
/// the same folder: what's still written for one can't get into another's file.
pub(super) fn part_name(nth: u32, file: u32) -> String {
    match nth {
        0 => format!("{file}.part"),
        _ => format!("{nth}-{file}.part"),
    }
}

impl Found {
    /// What's there of the `nth` part, and whether those that were `placed` are
    /// still there, if that matters.
    pub fn at(
        drives: &Drives,
        (staging, nth): (&Path, u32),
        placed: Option<Vec<(u32, PathBuf)>>,
    ) -> Self {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        let within = || {
            let there = |dir: &Path| dir.exists() && drives.away(dir).is_none();
            staging.parent().is_some_and(there)
        };
        let without = placed.is_some();
        let placed = placed.into_iter().flatten();
        let moved = placed.filter(|(_, at)| !at.exists());
        let moved = moved.map(|(f, _)| f).collect();
        let all = std::fs::read_dir(staging).and_then(|all| {
            // Nothing if only some of them can be seen.
            all.map(|e| Ok(e?.file_name()))
                .collect::<io::Result<Vec<_>>>()
        });
        let part = |name: &str| {
            let file = name.strip_suffix(".part")?.rsplit('-').next()?;
            let file = file.parse::<u32>().ok()?;
            (part_name(nth, file) == name).then_some(file)
        };
        let found = match all {
            Err(_) => Self {
                within: within(),
                moved,
                without,
                ..Self::default()
            },
            Ok(all) => Self {
                folder: true,
                within: true,
                parts: all.iter().filter_map(|e| part(e.to_str()?)).collect(),
                moved,
                without,
            },
        };
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        found
    }
}

/// A file that's being received. Who needs it first opens it.
pub(super) struct Staged {
    at: PathBuf,
    /// Some of what's in it counts as here.
    old: bool,
    staging: Arc<Staging>,
    file: OnceLock<File>,
    volume: OnceLock<Option<Arc<Volume>>>,
    #[cfg(all(test, target_os = "linux"))]
    on: OnceLock<Option<super::disk::Since>>,
}

impl Staged {
    pub fn new(at: PathBuf, old: bool, staging: Arc<Staging>) -> Self {
        Self {
            at,
            old,
            staging,
            file: OnceLock::new(),
            volume: OnceLock::new(),
            #[cfg(all(test, target_os = "linux"))]
            on: OnceLock::new(),
        }
    }

    /// Whether what's written to it would get there.
    #[cfg(all(test, target_os = "linux"))]
    fn lasts(&self) -> io::Result<()> {
        self.disk().map_or(Ok(()), |on| on.works())
    }

    #[cfg(all(test, target_os = "linux"))]
    fn disk(&self) -> Option<&super::disk::Since> {
        self.on.get()?.as_ref()
    }

    /// If that matters: whether it's open, still works, will say if some of it
    /// was lost, and is the file there.
    #[cfg(all(test, target_os = "linux"))]
    pub fn state(&self) -> Option<[bool; 4]> {
        use std::os::unix::fs::MetadataExt;
        let id = |m: std::fs::Metadata| m.ino();
        let open = self.file.get().map(|f| f.metadata().map(id).unwrap());
        let there = std::fs::metadata(&self.at).map(id).ok();
        let lost = self.disk().is_some_and(|on| on.lost());
        let state = [open.is_some(), self.lasts().is_ok(), lost, open == there];
        super::disk::matters(&self.at).then_some(state)
    }

    /// What it's on. If some of what was written to this one is lost, that says
    /// so, also when this one is closed.
    pub fn volume(&self) -> Option<Arc<Volume>> {
        self.volume.get()?.clone()
    }

    fn open(&self) -> io::Result<&File> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::answers(&self.at);
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        #[cfg(all(test, target_os = "linux"))]
        super::disk::works(&self.at)?;
        if let Some(file) = self.file.get() {
            #[cfg(all(test, target_os = "linux"))]
            self.lasts()?;
            return Ok(file);
        }
        let file = self.opened()?;
        let dir = self.at.parent().unwrap_or(&self.at);
        // Before anything is written to it.
        self.volume.get_or_init(|| self.staging.volume(dir));
        #[cfg(all(test, target_os = "linux"))]
        self.on.get_or_init(|| super::disk::since(&self.at));
        Ok(self.file.get_or_init(|| file))
    }

    /// Do `what` with it. If it isn't open, it isn't afterwards: there may be too
    /// many.
    fn once<R>(&self, what: impl FnOnce(&File) -> io::Result<R>) -> io::Result<R> {
        if self.file.get().is_some() {
            return what(self.open()?);
        }
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        #[cfg(all(test, target_os = "linux"))]
        super::disk::works(&self.at)?;
        what(&self.opened()?)
    }

    fn opened(&self) -> io::Result<File> {
        let dir = self.at.parent().unwrap_or(&self.at);
        let made = || {
            self.staging.made.load(Ordering::SeqCst)
                || self.staging.there.load(Ordering::SeqCst)
                    && dir.parent().is_some_and(|within| !within.exists())
                || self.staging.drives.away(dir).is_some()
        };
        let mut how = File::options();
        how.read(true).write(true).create(!self.old);
        let file = how.open(&self.at).or_else(|e| {
            if e.kind() != io::ErrorKind::NotFound || self.old || made() {
                return Err(e);
            }
            std::fs::create_dir_all(dir)?;
            how.open(&self.at)
        })?;
        self.staging.made.store(true, Ordering::SeqCst);
        if self.staging.over.load(Ordering::SeqCst) {
            // It may have been deleted before this.
            let _ = std::fs::remove_file(&self.at);
            let _ = std::fs::remove_dir(dir);
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(file)
    }

    pub fn write(&self, data: &[u8], at: u64) -> io::Result<()> {
        let wrote = self.open().and_then(|file| fsio::write_at(file, data, at));
        wrote.map_err(|e| self.why(e))?;
        #[cfg(all(test, target_os = "linux"))]
        super::disk::wrote(&self.at, at, data.len());
        self.volume().iter().for_each(|v| v.wrote(data.len()));
        meter().add(Io::DiskWrite, data.len());
        Ok(())
    }

    /// Whatever it's called: if its folder isn't there any more, that's why.
    fn why(&self, e: io::Error) -> io::Error {
        let there = self.at.parent().is_some_and(|dir| dir.exists());
        match there || !self.staging.made.load(Ordering::SeqCst) {
            true => e,
            false => io::ErrorKind::NotFound.into(),
        }
    }

    /// Have the volume it's on start with what was written to it.
    fn hand_over(&self, file: &File, volume: &Volume) -> io::Result<()> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::handed_over(&self.at)?;
        volume.takes(file)
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_data()?;
        #[cfg(all(test, target_os = "linux"))]
        super::disk::synced(&self.at, self.disk())?;
        Ok(())
    }
}

/// Which of the lists of a file's chunks was noted last. Several can be on
/// their way, and the disk does them in any order.
#[derive(Default)]
pub(super) struct Noted {
    made: AtomicU64,
    last: Mutex<u64>,
}

/// All chunks of a file that are here, to be noted once they're safe.
pub(super) struct Note {
    pub here: Bitmap,
    nth: u64,
    noted: Arc<Noted>,
}

impl Note {
    pub fn new(here: Bitmap, noted: &Arc<Noted>) -> Self {
        Self {
            here,
            nth: noted.made.fetch_add(1, Ordering::SeqCst) + 1,
            noted: noted.clone(),
        }
    }

    /// Without the `bad` ones. Whether that, or something newer, is noted now.
    fn save(&self, bad: &[u64], file: u32, id: &TransferId, store: &dyn StateStore) -> bool {
        let mut last = self.noted.last.lock().unwrap_or_else(|e| e.into_inner());
        if *last > self.nth {
            return true;
        }
        let mut here = self.here.clone();
        bad.iter().for_each(|i| here.clear(*i));
        let saved = store.save_bitmap(id, file, &here).is_ok();
        if saved {
            *last = self.nth;
        }
        saved
    }
}

/// Chunks of a file that are here, to be made safe.
pub(super) struct Unsafe {
    pub file: u32,
    /// What they were written to, or something new if that was closed.
    pub to: Arc<Staged>,
    pub chunks: Vec<Span>,
    /// Some were written to it before it was closed and opened again, or the disk
    /// has already said that something's wrong. If it failed them it may never say
    /// so: they have to be read.
    pub again: AtomicBool,
    /// This says so, whichever of them it was.
    pub volume: Option<Arc<Volume>>,
    /// All of it is here, and this is how long it is.
    pub whole: Option<u64>,
    pub note: Option<Note>,
    /// How often some of it was lost before.
    pub lost: u32,
}

/// What became of that.
pub(super) struct Kept {
    pub file: u32,
    pub to: Arc<Staged>,
    pub count: usize,
    pub lost: u32,
    /// All of them are safe but these. If the file isn't there, or some of it,
    /// that's an error of that name.
    pub how: io::Result<Vec<u64>>,
    /// All that's here of it is noted.
    pub noted: bool,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Self {
            file, count, how, ..
        } = self;
        let to = Arc::as_ptr(&self.to);
        write!(
            f,
            "{count} of {file} {how:?} {} {} {to:?}",
            self.noted, self.lost
        )
    }
}

impl Unsafe {
    fn is_nothing(&self) -> bool {
        self.chunks.is_empty() && self.whole.is_none()
    }

    /// If all of it should be here: whether it is, and nothing else.
    fn look(&self, file: &File) -> io::Result<()> {
        // It's moved by its name, and another disk may be there by now.
        #[cfg(unix)]
        if self.whole.is_some() {
            use std::os::unix::fs::MetadataExt;
            let id = |m: std::fs::Metadata| (m.dev(), m.ino());
            if id(file.metadata()?) != id(std::fs::metadata(&self.to.at)?) {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        if let Some(size) = self.whole {
            let there = file.metadata()?.len();
            if there < size {
                return Err(io::ErrorKind::NotFound.into());
            }
            // What was there before was longer.
            if there > size {
                file.set_len(size)?;
            }
        }
        Ok(())
    }

    /// Those that are lost. The others are safe now, if they weren't `already`.
    fn secure(&self, already: bool) -> io::Result<Vec<u64>> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        if self.is_nothing() {
            return Ok(Vec::new());
        }
        self.to.once(|file| {
            self.look(file)?;
            let mut bad = Vec::new();
            if already {
                return Ok(bad);
            }
            self.to.sync(file)?;
            if self.again.load(Ordering::SeqCst) {
                let mut buf = Vec::new();
                // If it can't be read now it's not here either.
                let is_in = |c: &Span, buf: &mut _| c.is_in(file, buf).unwrap_or(false);
                let gone = self.chunks.iter().filter(|c| !is_in(c, &mut buf));
                bad.extend(gone.map(|c| c.index));
            }
            Ok(bad)
        })
    }

    /// Make them safe, and only then note that they're here.
    fn keep(
        &self,
        already: bool,
        id: &TransferId,
        store: &dyn StateStore,
    ) -> (io::Result<Vec<u64>>, bool) {
        let how = self.secure(already).map_err(|e| self.to.why(e));
        let noted = match (&how, &self.note) {
            (Ok(bad), Some(note)) => note.save(bad, self.file, id, store),
            _ => false,
        };
        (how, noted)
    }
}

/// Ask for all of these at once. If something was lost, or that's not known, it
/// has to be asked for each.
fn are_safe(all: &[&Unsafe]) -> bool {
    let Some(volume) = &all[0].volume else {
        return false;
    };
    let there = fsio::at_once(all, |of| {
        let takes = |file: &File| of.look(file).and_then(|()| of.to.hand_over(file, volume));
        let takes = of.is_nothing() || of.to.once(takes).is_ok();
        of.again.fetch_or(!takes, Ordering::SeqCst);
        takes
    });
    // Some file systems don't have the disk itself write what it holds back: that's
    // only done for a file.
    let last = |of: &&Unsafe| of.to.once(|file| of.to.sync(file)).is_ok();
    there.into_iter().all(|there| there)
        && volume.sync()
        && all.iter().find(|of| !of.is_nothing()).is_none_or(last)
}

/// Make these safe, all at once.
pub(super) fn keep(all: Vec<Unsafe>, id: &TransferId, store: &dyn StateStore) -> Vec<Kept> {
    let volume = all.iter().find_map(|of| of.volume.clone());
    let is_on = |of: &Unsafe| {
        let both = of.volume.as_ref().zip(volume.as_ref());
        both.is_some_and(|(a, b)| Arc::ptr_eq(a, b))
    };
    let on_it: Vec<&Unsafe> = all.iter().filter(|of| is_on(of)).collect();
    let safe = on_it.len() >= volume::MANY
        && volume.as_ref().is_some_and(|v| v.works() && v.is_quick())
        && are_safe(&on_it);
    let how = fsio::at_once(&all, |of| of.keep(safe && is_on(of), id, store));
    for of in &all {
        let bytes = of.chunks.iter().map(|c| i64::from(c.len)).sum();
        of.volume.iter().for_each(|v| v.safe(bytes));
    }
    let kept = |(of, (how, noted)): (Unsafe, _)| Kept {
        file: of.file,
        count: of.chunks.len(),
        to: of.to,
        lost: of.lost,
        how,
        noted,
    };
    all.into_iter().zip(how).map(kept).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::FsStore;

    /// Also if the older one gets to the disk after it.
    #[test]
    fn the_newest_note_counts() {
        let dir = tempfile::tempdir().unwrap();
        let store = FsStore::open(dir.path()).unwrap();
        let id = TransferId([7; 16]);
        let noted = Arc::default();
        let note = |here: &[u64]| {
            let mut all = Bitmap::new(4);
            for i in here {
                all.set(*i);
            }
            Note::new(all, &noted)
        };
        let (old, new) = (note(&[0, 1, 2]), note(&[0, 1, 3]));
        assert!(new.save(&[1], 0, &id, &store));
        assert!(old.save(&[], 0, &id, &store));
        let there = store.load_bitmap(&id, 0, 4).unwrap().unwrap();
        assert_eq!(Vec::from_iter(there.ones()), [0, 3]);
        assert!(note(&[2]).save(&[], 0, &id, &store));
        let there = store.load_bitmap(&id, 0, 4).unwrap().unwrap();
        assert_eq!(Vec::from_iter(there.ones()), [2]);
    }
}
