//! Received files on their way to their place. A chunk is *here* once it's
//! written, but *safe* only once the disk said so. Until then it's gone with a
//! power cut, or a drive that's pulled out. And a disk that couldn't write it
//! after all says so only once.

use super::{
    activity::{meter, Io},
    fsio,
};
use crate::{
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
        Arc, Mutex, OnceLock,
    },
};

/// What a chunk is known by: its hash, or that of a file that has no other.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(super) struct Known {
    pub hash: Hash,
    /// The latter, and what's in it besides: how large chunks and the file are.
    pub alone: Option<(u32, u64)>,
}

impl Known {
    pub fn is(&self, data: &[u8]) -> bool {
        let hash = manifest::chunk_hash(data);
        self.hash
            == match self.alone {
                Some((chunk, size)) => manifest::file_root(chunk, size, &[hash]),
                None => hash,
            }
    }
}

/// A chunk, and where it is in its file.
pub(super) struct Span {
    pub index: u64,
    pub at: u64,
    pub len: u32,
    pub known: Known,
}

impl Span {
    /// Whether it's in this file, as far as that can be read.
    pub fn is_in(&self, file: &File, buf: &mut Vec<u8>) -> io::Result<bool> {
        buf.resize(self.len as usize, 0);
        let read = fsio::read_at(file, buf, self.at);
        meter().add(Io::DiskRead, buf.len());
        match read {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            read => read.map(|()| self.known.is(buf)),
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
}

/// What there is of a transfer on the disk it's received on.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// Whether its folder is there, and the one that's in.
    pub folder: bool,
    pub within: bool,
    /// Files that aren't in their place yet.
    pub parts: BTreeSet<u32>,
    /// Those that were, and aren't any more.
    pub moved: Vec<u32>,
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
    /// What's there of the `nth` part, and whether these are still in their
    /// places.
    pub fn at((staging, nth): (&Path, u32), placed: Vec<(u32, PathBuf)>) -> Self {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        let within = || staging.parent().is_some_and(|dir| dir.exists());
        let moved = placed.into_iter().filter(|(_, at)| !at.exists());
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
        match all {
            Err(_) => Self {
                within: within(),
                moved,
                ..Self::default()
            },
            Ok(all) => Self {
                folder: true,
                within: true,
                parts: all.iter().filter_map(|e| part(e.to_str()?)).collect(),
                moved,
            },
        }
    }
}

/// A file that's being received. Who needs it first opens it.
pub(super) struct Staged {
    at: PathBuf,
    /// Some of what's in it counts as here.
    old: bool,
    staging: Arc<Staging>,
    file: OnceLock<File>,
    #[cfg(all(test, target_os = "linux"))]
    on: OnceLock<usize>,
}

impl Staged {
    pub fn new(at: PathBuf, old: bool, staging: Arc<Staging>) -> Self {
        Self {
            at,
            old,
            staging,
            file: OnceLock::new(),
            #[cfg(all(test, target_os = "linux"))]
            on: OnceLock::new(),
        }
    }

    /// Whether what's written to it would get there.
    #[cfg(all(test, target_os = "linux"))]
    fn lasts(&self) -> io::Result<()> {
        let on = self.on.get();
        on.map_or(Ok(()), |on| super::disk::still(&self.at, *on))
    }

    /// If that matters: whether it's open, still works, and is the file there.
    #[cfg(all(test, target_os = "linux"))]
    pub fn state(&self) -> Option<(bool, bool, bool)> {
        use std::os::unix::fs::MetadataExt;
        let id = |m: std::fs::Metadata| m.ino();
        let open = self.file.get().map(|f| f.metadata().map(id).unwrap());
        let there = std::fs::metadata(&self.at).map(id).ok();
        let state = (open.is_some(), self.lasts().is_ok(), open == there);
        super::disk::matters(&self.at).then_some(state)
    }

    fn open(&self) -> io::Result<&File> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        #[cfg(all(test, target_os = "linux"))]
        super::disk::works(&self.at)?;
        if let Some(file) = self.file.get() {
            #[cfg(all(test, target_os = "linux"))]
            self.lasts()?;
            return Ok(file);
        }
        let dir = self.at.parent().unwrap_or(&self.at);
        let made = self.staging.made.load(Ordering::SeqCst)
            || self.staging.there.load(Ordering::SeqCst)
                && dir.parent().is_some_and(|within| !within.exists());
        let mut how = File::options();
        how.read(true).write(true).create(!self.old);
        let file = how.open(&self.at).or_else(|e| {
            if e.kind() != io::ErrorKind::NotFound || self.old || made {
                return Err(e);
            }
            std::fs::create_dir_all(dir)?;
            how.open(&self.at)
        })?;
        #[cfg(all(test, target_os = "linux"))]
        let _ = self.on.set(super::disk::pulled(&self.at));
        self.staging.made.store(true, Ordering::SeqCst);
        if self.staging.over.load(Ordering::SeqCst) {
            // It may have been deleted before this.
            let _ = std::fs::remove_file(&self.at);
            let _ = std::fs::remove_dir(dir);
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(self.file.get_or_init(|| file))
    }

    pub fn write(&self, data: &[u8], at: u64) -> io::Result<()> {
        let wrote = self.open().and_then(|file| fsio::write_at(file, data, at));
        wrote.map_err(|e| self.why(e))?;
        #[cfg(all(test, target_os = "linux"))]
        super::disk::wrote(&self.at, at, data.len());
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

    fn sync(&self) -> io::Result<()> {
        self.open()?.sync_data()?;
        #[cfg(all(test, target_os = "linux"))]
        super::disk::synced(&self.at);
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
    /// Some were written to it before it was closed and opened again. If the
    /// disk failed them it may never say so: they have to be read.
    pub again: bool,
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
    fn secure(&self) -> io::Result<Vec<u64>> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        if self.chunks.is_empty() && self.whole.is_none() {
            return Ok(Vec::new());
        }
        let file = self.to.open()?;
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
        self.to.sync()?;
        let mut bad = Vec::new();
        if self.again {
            let mut buf = Vec::new();
            // If it can't be read now it's not here either.
            let is_in = |c: &Span, buf: &mut _| c.is_in(file, buf).unwrap_or(false);
            let gone = self.chunks.iter().filter(|c| !is_in(c, &mut buf));
            bad.extend(gone.map(|c| c.index));
        }
        Ok(bad)
    }

    /// Make them safe, and only then note that they're here.
    fn keep(&self, id: &TransferId, store: &dyn StateStore) -> (io::Result<Vec<u64>>, bool) {
        let how = self.secure().map_err(|e| self.to.why(e));
        let noted = match (&how, &self.note) {
            (Ok(bad), Some(note)) => note.save(bad, self.file, id, store),
            _ => false,
        };
        (how, noted)
    }
}

/// Make these safe, all at once.
pub(super) fn keep(all: Vec<Unsafe>, id: &TransferId, store: &dyn StateStore) -> Vec<Kept> {
    let how = fsio::at_once(&all, |of| of.keep(id, store));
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
