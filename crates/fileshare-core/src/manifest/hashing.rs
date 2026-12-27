//! Reading files to know their hashes.

use super::Hash;
use crate::{
    cdc::{Chunks, How},
    engine::{
        activity::{meter, Io},
        Hashing,
    },
    Error, Result,
};
use std::{
    collections::HashMap,
    fs::Metadata,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, TryLockError, Weak,
    },
    time::{Duration, SystemTime},
};

/// How far hashing files has got, readable while it runs, and a way to
/// stop it.
#[derive(Debug, Default)]
pub struct HashProgress {
    /// Bytes read so far, all files together.
    pub bytes: AtomicU64,
    /// Files finished.
    pub files_done: AtomicU32,
    /// If it's busy with a large one, which that is, counted from 1.
    pub at: AtomicU32,
    /// Set to stop: reading fails with [`Error::Cancelled`].
    pub cancel: AtomicBool,
}

impl HashProgress {
    /// In words for the apps, when it's this much altogether.
    pub(crate) fn of(&self, bytes_total: u64, files_total: u32) -> Hashing {
        Hashing {
            bytes_done: self.bytes.load(Ordering::Relaxed).min(bytes_total),
            bytes_total,
            files_done: self.files_done.load(Ordering::Relaxed).min(files_total),
            files_total,
            current: None,
        }
    }

    fn stopped(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// A file's size, what stands for it in an offer, and its chunks.
pub type Hashed = (u64, Hash, Arc<Chunks>);

/// Counts what goes through a reader, and stops it when cancelled.
struct Counting<'a, R> {
    inner: R,
    progress: &'a HashProgress,
}

impl<R: Read> Read for Counting<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.progress.stopped() {
            return Err(std::io::Error::other(CANCELLED));
        }
        let n = self.inner.read(buf)?;
        self.progress.bytes.fetch_add(n as u64, Ordering::Relaxed);
        meter().add(Io::DiskRead, n);
        Ok(n)
    }
}

const CANCELLED: &str = "stopped while hashing";

fn cancelled_or(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::Other && e.to_string() == CANCELLED {
        stopped()
    } else {
        e.into()
    }
}

fn stopped() -> Error {
    Error::Cancelled("stopped while preparing".into())
}

/// Read a file on disk, and cut it into chunks.
pub fn hash_file(path: &Path, how: How, progress: &HashProgress) -> Result<Hashed> {
    let mut inner = super::open(path)?;
    let mut size = inner.metadata()?.len();
    loop {
        let file = Counting { inner, progress };
        let chunks = how.cut(size).read(file, size).map_err(cancelled_or)?;
        // It may have grown meanwhile, or the other way round.
        let read = chunks.bytes();
        if how.cut(read) == how.cut(size) {
            let root = super::root(how.version(), how.alone(), read, chunks.list());
            return Ok((read, root, Arc::new(chunks)));
        }
        (inner, size) = (super::open(path)?, read);
    }
}

pub(crate) fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// A file as it is now, and how it's cut.
type Of = (PathBuf, u64, Option<SystemTime>, How);

/// Files that several sends want hashed at the same time: one reads each, and
/// the others wait for it.
#[derive(Debug, Default)]
pub struct Shared(Mutex<HashMap<Of, Weak<One>>>);

#[derive(Debug, Default)]
struct One {
    /// Locked by who reads it.
    hashed: Mutex<Option<Hashed>>,
    /// Who that is, and how much it had read before.
    by: Mutex<Option<(Arc<HashProgress>, u64)>>,
}

/// One send. What it has asked for stays known until it's dropped.
pub struct Reader<'a> {
    all: &'a Shared,
    held: Mutex<Vec<Arc<One>>>,
    progress: Arc<HashProgress>,
}

impl Shared {
    pub fn reader(&self, progress: Arc<HashProgress>) -> Reader<'_> {
        Reader {
            all: self,
            held: Mutex::default(),
            progress,
        }
    }

    fn one(&self, of: Of) -> Arc<One> {
        let mut all = self.0.lock().unwrap();
        let known = all.get(&of).and_then(Weak::upgrade);
        known.unwrap_or_else(|| {
            let new = Arc::<One>::default();
            all.insert(of, Arc::downgrade(&new));
            new
        })
    }
}

impl Reader<'_> {
    /// What `read` says of this file, or has said to another send.
    pub fn read(
        &self,
        (path, meta, how): (&Path, &Metadata, How),
        read: impl FnOnce(&HashProgress) -> Result<Hashed>,
    ) -> Result<Hashed> {
        let of = (path.into(), meta.len(), meta.modified().ok(), how);
        let one = self.all.one(of);
        self.held.lock().unwrap().push(one.clone());
        let progress = &self.progress;
        // To its user it's as if this one read it.
        let mut seen = 0;
        loop {
            let mut hashed = match one.hashed.try_lock() {
                Ok(hashed) => hashed,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    if progress.stopped() {
                        return Err(stopped());
                    }
                    let by = one.by.lock().unwrap();
                    let read = by.as_ref().map_or(0, |(by, before)| {
                        by.bytes.load(Ordering::Relaxed).saturating_sub(*before)
                    });
                    drop(by);
                    let more = read.min(meta.len()).saturating_sub(seen);
                    progress.bytes.fetch_add(more, Ordering::Relaxed);
                    seen += more;
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            if let Some(hashed) = &*hashed {
                let more = hashed.0.saturating_sub(seen);
                progress.bytes.fetch_add(more, Ordering::Relaxed);
                return Ok(hashed.clone());
            }
            // Nobody has yet, or who did has given up.
            let before = progress.bytes.fetch_sub(seen, Ordering::Relaxed) - seen;
            *one.by.lock().unwrap() = Some((progress.clone(), before));
            return Ok(hashed.insert(read(progress)?).clone());
        }
    }
}

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        self.held.get_mut().unwrap().clear();
        let mut all = self.all.0.lock().unwrap();
        all.retain(|_, one| one.strong_count() > 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    /// Of several at once only one reads. If that one is stopped, another does.
    #[test]
    fn read_once_for_all() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("file");
        std::fs::write(&path, [7; 10_000]).unwrap();
        let meta = path.metadata().unwrap();
        for stopped in [false, true] {
            let (shared, begun) = (Shared::default(), Barrier::new(2));
            let (reads, other) = (AtomicU32::new(0), Barrier::new(2));
            let read = |progress: &HashProgress| {
                reads.fetch_add(1, Ordering::Relaxed);
                hash_file(&path, How::Each(4096), progress)
            };
            let of = || (&*path, &meta, How::Each(4096));
            std::thread::scope(|scope| {
                let first = scope.spawn(|| {
                    let reader = shared.reader(Arc::default());
                    let read = reader.read(of(), |progress| {
                        begun.wait();
                        // The other one waits for this one by now, or soon.
                        std::thread::sleep(Duration::from_millis(50));
                        progress.cancel.store(stopped, Ordering::Relaxed);
                        read(progress)
                    });
                    other.wait();
                    read
                });
                begun.wait();
                let progress = Arc::<HashProgress>::default();
                let second = shared.reader(progress.clone()).read(of(), read).unwrap();
                other.wait();
                assert_eq!(progress.bytes.load(Ordering::Relaxed), 10_000);
                match first.join().unwrap() {
                    Ok(first) => assert_eq!(first, second),
                    Err(e) => assert!(stopped, "{e}"),
                }
            });
            assert_eq!(reads.into_inner(), 1 + u32::from(stopped));
            assert!(shared.0.into_inner().unwrap().is_empty());
        }
    }
}
