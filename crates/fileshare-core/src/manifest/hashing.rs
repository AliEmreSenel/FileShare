//! Reading files to know their hashes.

use super::{chunk_hash, file_root, Hash};
use crate::{
    engine::{
        activity::{meter, Io},
        fsio, Hashing,
    },
    Error, Result,
};
use std::{
    collections::HashMap,
    fs::{File, Metadata},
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
    /// Files finished, which is about how far in the list it is.
    pub files_done: AtomicU32,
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

/// How much of a file is read before it's hashed, by all processors at once.
const TOGETHER: u64 = 16 << 20;

/// Hash a file on disk, returning (size, root, chunk hashes).
pub fn hash_file(
    path: &Path,
    chunk_size: u32,
    progress: &HashProgress,
) -> Result<(u64, Hash, Vec<Hash>)> {
    let inner = File::open(path)?;
    let len = inner.metadata()?.len().clamp(1, TOGETHER);
    let mut f = Counting { inner, progress };
    let chunk = chunk_size as usize;
    let mut buf = vec![0u8; len.div_ceil(chunk_size as u64) as usize * chunk];
    let mut hashes = Vec::new();
    let mut size = 0u64;
    loop {
        let n = read_full(&mut f, &mut buf).map_err(cancelled_or)?;
        let chunks: Vec<_> = buf[..n].chunks(chunk).collect();
        hashes.extend(fsio::on_all_processors(&chunks, |chunk| chunk_hash(chunk)));
        size += n as u64;
        if n < buf.len() {
            break;
        }
    }
    Ok((size, file_root(chunk_size, size, &hashes), hashes))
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

/// As [`hash_file`], in chunks that depend on the content.
pub fn cut_file(path: &Path, progress: &HashProgress) -> Result<(u64, Hash, Vec<(u32, Hash)>)> {
    let f = Counting {
        inner: File::open(path)?,
        progress,
    };
    let descs = crate::cdc::chunk_reader(
        f,
        crate::cdc::CDC_MIN_SIZE as usize,
        crate::cdc::CDC_AVG_SIZE as usize,
        crate::cdc::CDC_MAX_SIZE as usize,
    )
    .map_err(cancelled_or)?;
    let size: u64 = descs.iter().map(|c| c.len as u64).sum();
    let root = crate::cdc::cdc_file_root(&descs);
    let pairs = descs.into_iter().map(|c| (c.len, c.hash)).collect();
    Ok((size, root, pairs))
}

/// A file's size, its root, and the hashes of its chunks.
type Hashed<H> = (u64, Hash, H);

/// A file as it is now, and the size of its chunks.
type Of = (PathBuf, u64, Option<SystemTime>, u32);

/// Files that several sends want hashed at the same time: one reads each, and
/// the others wait for it.
#[derive(Debug)]
pub struct Shared<H>(Mutex<HashMap<Of, Weak<One<H>>>>);

#[derive(Debug)]
struct One<H> {
    /// Locked by who reads it.
    hashed: Mutex<Option<Hashed<H>>>,
    /// Who that is, and how much it had read before.
    by: Mutex<Option<(Arc<HashProgress>, u64)>>,
}

/// One send. What it has asked for stays known until it's dropped.
pub struct Reader<'a, H> {
    all: &'a Shared<H>,
    held: Mutex<Vec<Arc<One<H>>>>,
    progress: Arc<HashProgress>,
}

impl<H> Default for Shared<H> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<H> Shared<H> {
    pub fn reader(&self, progress: Arc<HashProgress>) -> Reader<'_, H> {
        Reader {
            all: self,
            held: Mutex::default(),
            progress,
        }
    }

    fn one(&self, of: Of) -> Arc<One<H>> {
        let mut all = self.0.lock().unwrap();
        let known = all.get(&of).and_then(Weak::upgrade);
        known.unwrap_or_else(|| {
            let (hashed, by) = Default::default();
            let new = Arc::new(One { hashed, by });
            all.insert(of, Arc::downgrade(&new));
            new
        })
    }
}

impl<H: Clone> Reader<'_, H> {
    /// What `read` says of this file, or has said to another send.
    pub fn read(
        &self,
        (path, meta, chunk): (&Path, &Metadata, u32),
        read: impl FnOnce(&HashProgress) -> Result<Hashed<H>>,
    ) -> Result<Hashed<H>> {
        let of = (path.into(), meta.len(), meta.modified().ok(), chunk);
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

impl<H> Drop for Reader<'_, H> {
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
                hash_file(&path, 4096, progress)
            };
            let of = || (&*path, &meta, 4096);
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
