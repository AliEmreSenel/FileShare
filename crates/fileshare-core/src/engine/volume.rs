//! Many small files are made safe at once, by asking for all that's on their
//! file system. Asking for each of them takes up to 14 times as long.

use std::{fs::File, path::Path};

#[cfg(target_os = "linux")]
use std::{
    os::{fd::AsRawFd as _, unix::fs::MetadataExt as _},
    sync::atomic::{AtomicI64, Ordering::SeqCst},
};

/// The same for all there are.
#[cfg(target_os = "linux")]
static ALL_WAIT: AtomicI64 = AtomicI64::new(0);

/// If fewer than that are to be made safe, each is asked for.
pub(super) const MANY: usize = if cfg!(test) { 2 } else { 16 };

/// The file system that some files are on. If something is lost of what's
/// written to them once this is there, it says so, though not what that was.
#[derive(Debug)]
pub(super) struct Volume {
    #[cfg(target_os = "linux")]
    dir: File,
    #[cfg(target_os = "linux")]
    dev: u64,
    /// It said so, and won't again.
    #[cfg(target_os = "linux")]
    failed: std::sync::atomic::AtomicBool,
    /// Only one at a time asks, or only one of them would hear it.
    #[cfg(target_os = "linux")]
    asks: std::sync::Mutex<()>,
    /// Bytes written to these files that aren't safe yet.
    #[cfg(target_os = "linux")]
    waits: AtomicI64,
    #[cfg(all(test, target_os = "linux"))]
    test: Option<super::disk::Since>,
}

#[cfg(not(target_os = "linux"))]
impl Volume {
    pub fn of(_: &Path) -> Option<Self> {
        None
    }

    pub fn works(&self) -> bool {
        false
    }

    pub fn is_quick(&self) -> bool {
        false
    }

    pub fn wrote(&self, _: usize) {}

    pub fn safe(&self, _: i64) {}

    pub fn takes(&self, _: &File) -> std::io::Result<()> {
        Ok(())
    }

    pub fn sync(&self) -> bool {
        false
    }
}

#[cfg(target_os = "linux")]
impl Volume {
    /// The one this folder is on, if it can do that.
    pub fn of(dir: &Path) -> Option<Self> {
        #[cfg(test)]
        let test = super::disk::since(dir);
        let open = File::open(dir).ok()?;
        let can = tells() && is_local(&open);
        #[cfg(test)]
        let can = can || test.is_some();
        let dev = open.metadata().ok()?.dev();
        can.then(|| Self {
            dir: open,
            dev,
            failed: Default::default(),
            asks: Default::default(),
            waits: Default::default(),
            #[cfg(test)]
            test,
        })
    }

    pub fn works(&self) -> bool {
        !self.failed.load(SeqCst)
    }

    /// Whether other programs have little to write: it waits for that too.
    pub fn is_quick(&self) -> bool {
        let all = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        cfg!(test) || others(&all, ALL_WAIT.load(SeqCst).max(0) as u64) < 256 << 20
    }

    pub fn wrote(&self, bytes: usize) {
        self.waits.fetch_add(bytes as i64, SeqCst);
        ALL_WAIT.fetch_add(bytes as i64, SeqCst);
    }

    /// These don't wait any more.
    pub fn safe(&self, bytes: i64) {
        self.waits.fetch_sub(bytes, SeqCst);
        ALL_WAIT.fetch_sub(bytes, SeqCst);
    }

    /// Have it start with what was written to this file. It may find no room for
    /// that by now, which it says here, but not in [`Self::sync`].
    pub fn takes(&self, file: &File) -> std::io::Result<()> {
        // The drive may have been away, and be another one.
        let same = file.metadata()?.dev() == self.dev;
        #[cfg(test)]
        let same = same && self.test.as_ref().is_none_or(|on| on.works().is_ok());
        if !same {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        // SAFETY: the file is open, and nothing else is handed over.
        match unsafe { libc::sync_file_range(file.as_raw_fd(), 0, 0, libc::SYNC_FILE_RANGE_WRITE) }
        {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    }

    /// Whether all that was written to it is safe now.
    pub fn sync(&self) -> bool {
        #[cfg(test)]
        super::disk::waits();
        let _one = self.asks.lock().unwrap_or_else(|e| e.into_inner());
        if !self.works() {
            return false;
        }
        #[cfg(test)]
        let made_up = self.test.as_ref().map(|since| since.all_synced());
        #[cfg(not(test))]
        let made_up: Option<bool> = None;
        let safe = match made_up {
            Some(safe) => safe,
            None => rustix::fs::syncfs(&self.dir).is_ok(),
        };
        if !safe {
            self.failed.store(true, SeqCst);
        }
        safe
    }

    /// Whether it works, and whether it will say that something was lost.
    #[cfg(test)]
    pub fn state(&self) -> (bool, bool) {
        let lost = self.test.as_ref().is_some_and(|since| since.lost());
        (self.works(), lost)
    }
}

#[cfg(target_os = "linux")]
impl Drop for Volume {
    fn drop(&mut self) {
        ALL_WAIT.fetch_sub(*self.waits.get_mut(), SeqCst);
    }
}

/// How many bytes others have to write, by what the system says and what's
/// `ours`.
#[cfg(target_os = "linux")]
fn others(meminfo: &str, ours: u64) -> u64 {
    let kib = |line: &str| line.split_whitespace().nth(1)?.parse::<u64>().ok();
    let waits = |line: &&str| line.starts_with("Dirty:") || line.starts_with("Writeback:");
    let all: u64 = meminfo.lines().filter(waits).filter_map(kib).sum();
    (all << 10).saturating_sub(ours)
}

/// Whether the system says at all if something was lost: since Linux 5.8.
#[cfg(target_os = "linux")]
fn tells() -> bool {
    static TELLS: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        let name = rustix::system::uname();
        let name = name.release().to_string_lossy();
        let mut parts = name.split(['.', '-']).map(|n| n.parse::<u32>().ok());
        let mut next = || parts.next().flatten().unwrap_or(0);
        (next(), next()) >= (5, 8)
    });
    *TELLS
}

/// Others don't say so, or don't ask those they get their files from.
#[cfg(target_os = "linux")]
fn is_local(dir: &File) -> bool {
    /// ext4, btrfs, xfs, f2fs, FAT and exFAT.
    const LOCAL: [u32; 6] = [
        0xef53,
        0x9123_683e,
        0x5846_5342,
        0xf2f5_2010,
        0x4d44,
        0x2011_bab0,
    ];
    rustix::fs::fstatfs(dir).is_ok_and(|of| LOCAL.contains(&(of.f_type as u32)))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::engine::disk;
    use std::sync::{Arc, Mutex};

    /// Only on a disk, and if there's one of these here.
    #[test]
    fn a_real_one_works() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), "a").unwrap();
        if let Some(volume) = Volume::of(dir.path()) {
            assert!(volume.sync() && volume.works());
        }
        assert!(Volume::of(Path::new("/proc")).is_none());
    }

    /// The disk says it once.
    #[test]
    fn two_who_ask_at_once_both_hear_what_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        disk::put(dir.path());
        let volume = Arc::new(Volume::of(dir.path()).unwrap());
        disk::wrote(&dir.path().join("a"), 0, 1);
        disk::fail(dir.path());
        disk::fail(dir.path());
        let (other, heard) = (volume.clone(), Arc::new(Mutex::new(None)));
        let hears = heard.clone();
        let other = Box::new(move || *hears.lock().unwrap() = Some(other.sync()));
        let mut one = None;
        disk::meanwhile(0, other, || one = Some(volume.sync()));
        assert_eq!((one, *heard.lock().unwrap()), (Some(false), Some(false)));
    }

    #[test]
    fn only_what_others_write_is_waited_for() {
        let all = "MemFree: 9 kB\nDirty:   3000 kB\nWriteback: 1000 kB\nWritebackTmp: 7 kB\n";
        assert_eq!(others(all, 0), 4000 << 10);
        assert_eq!(others(all, 1000 << 10), 3000 << 10);
        assert_eq!(others(all, 1 << 40), 0);
    }
}
