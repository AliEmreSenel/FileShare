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
    fs::File,
    io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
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
    /// Whether it's in this file.
    pub fn is_in(&self, file: &File, buf: &mut Vec<u8>) -> bool {
        buf.resize(self.len as usize, 0);
        let read = fsio::read_at(file, buf, self.at).is_ok();
        meter().add(Io::DiskRead, buf.len());
        read && manifest::chunk_hash(buf) == self.hash
    }
}

/// A file that's being received. Who needs it first opens it.
pub(super) struct Staged {
    at: PathBuf,
    /// Its transfer is over, and all that was here of it is deleted.
    over: Arc<AtomicBool>,
    file: OnceLock<File>,
}

impl Staged {
    pub fn new(at: PathBuf, over: Arc<AtomicBool>) -> Self {
        let file = OnceLock::new();
        Self { at, over, file }
    }

    fn open(&self) -> io::Result<&File> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        if let Some(file) = self.file.get() {
            return Ok(file);
        }
        let dir = self.at.parent().unwrap_or(&self.at);
        std::fs::create_dir_all(dir)?;
        let mut how = File::options();
        how.read(true).write(true).create(true).truncate(false);
        let file = how.open(&self.at)?;
        if self.over.load(Ordering::SeqCst) {
            // It may have been deleted before this.
            let _ = std::fs::remove_file(&self.at);
            let _ = std::fs::remove_dir(dir);
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(self.file.get_or_init(|| file))
    }

    pub fn write(&self, data: &[u8], at: u64) -> io::Result<()> {
        fsio::write_at(self.open()?, data, at)?;
        #[cfg(all(test, target_os = "linux"))]
        super::disk::wrote(&self.at, at, data.len());
        meter().add(Io::DiskWrite, data.len());
        Ok(())
    }

    fn sync(&self) -> io::Result<()> {
        self.open()?.sync_data()?;
        #[cfg(all(test, target_os = "linux"))]
        super::disk::synced(&self.at)?;
        Ok(())
    }
}

/// Chunks of a file that are here, to be made safe.
pub(super) struct Unsafe {
    pub file: u32,
    /// What they were written to, unless that was closed.
    pub to: Option<Arc<Staged>>,
    pub at: PathBuf,
    pub over: Arc<AtomicBool>,
    pub chunks: Vec<Span>,
    /// Some were written to it before it was closed and opened again. If the
    /// disk failed them it may never say so: they have to be read.
    pub again: bool,
    /// All of it is here, and this is how long it is.
    pub whole: Option<u64>,
    /// All chunks that are here, to be noted once they're safe.
    pub bitmap: Option<Bitmap>,
    /// How often some of it was lost before.
    pub lost: u32,
}

/// What became of that.
pub(super) struct Kept {
    pub file: u32,
    pub to: Option<Arc<Staged>>,
    pub count: usize,
    pub lost: u32,
    pub how: io::Result<Safe>,
    /// Nothing more has to be noted.
    pub noted: bool,
}

#[derive(Debug)]
pub(super) enum Safe {
    /// All but these.
    But(Vec<u64>),
    /// Someone deleted or shortened the file.
    Gone,
    /// The folder it's for isn't there.
    Away,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Self {
            file, count, how, ..
        } = self;
        write!(f, "{count} of {file} {how:?} {}", self.noted)
    }
}

impl Unsafe {
    fn secure(&self) -> io::Result<Safe> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        if self.whole.is_some() || self.again {
            let least = self.whole.unwrap_or(1);
            let there = match std::fs::metadata(&self.at) {
                Ok(m) => m.len(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
                Err(e) => return Err(e),
            };
            if there < least {
                let folder = self.at.ancestors().nth(2);
                return Ok(match folder.is_some_and(|dir| dir.exists()) {
                    true => Safe::Gone,
                    false => Safe::Away,
                });
            }
            // What was there before was longer.
            if let Some(size) = self.whole.filter(|size| there > *size) {
                File::options()
                    .write(true)
                    .open(&self.at)?
                    .set_len(size)?;
            }
        } else if self.chunks.is_empty() {
            return Ok(Safe::But(Vec::new()));
        }
        let own;
        let to = match &self.to {
            Some(to) => to,
            None => {
                own = Arc::new(Staged::new(self.at.clone(), self.over.clone()));
                &own
            }
        };
        to.sync()?;
        let mut bad = Vec::new();
        if self.again {
            let (file, mut buf) = (to.open()?, Vec::new());
            let gone = self.chunks.iter().filter(|c| !c.is_in(file, &mut buf));
            bad.extend(gone.map(|c| c.index));
        }
        Ok(Safe::But(bad))
    }

    /// Make them safe, and only then note that they're here.
    fn keep(&self, id: &TransferId, store: &dyn StateStore) -> (io::Result<Safe>, bool) {
        let how = self.secure();
        let noted = match (&how, &self.bitmap) {
            (Ok(Safe::But(bad)), Some(here)) => {
                let mut here = here.clone();
                bad.iter().for_each(|i| here.clear(*i));
                store.save_bitmap(id, self.file, &here).is_ok()
            }
            _ => self.bitmap.is_none(),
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
