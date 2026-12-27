//! Many small files are made safe at once, by asking for all that's on their
//! file system. Asking for each of them takes up to 14 times as long.

use std::path::Path;

/// If fewer than that are to be made safe, each is asked for.
pub(super) const MANY: usize = if cfg!(test) { 2 } else { 16 };

/// The file system that some files are on. If something is lost of what's
/// written to them once this is there, it says so, though not what that was.
#[derive(Debug)]
pub(super) struct Volume {
    #[cfg(target_os = "linux")]
    dir: std::fs::File,
    /// It said so, and won't again.
    #[cfg(target_os = "linux")]
    failed: std::sync::atomic::AtomicBool,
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
        let open = std::fs::File::open(dir).ok()?;
        let can = tells() && is_local(&open);
        #[cfg(test)]
        let can = can || test.is_some();
        can.then(|| Self {
            dir: open,
            failed: Default::default(),
            #[cfg(test)]
            test,
        })
    }

    pub fn works(&self) -> bool {
        !self.failed.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether other programs have little to write: it waits for that too.
    pub fn is_quick(&self) -> bool {
        let all = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let kib = |line: &str| line.split_whitespace().nth(1)?.parse::<u64>().ok();
        let waits = |line: &&str| line.starts_with("Dirty:") || line.starts_with("Writeback:");
        cfg!(test) || all.lines().filter(waits).filter_map(kib).sum::<u64>() < 256 << 10
    }

    /// Whether all that was written to it is safe now.
    pub fn sync(&self) -> bool {
        #[cfg(test)]
        super::disk::waits();
        #[cfg(test)]
        let made_up = self.test.as_ref().map(|since| since.all_synced());
        #[cfg(not(test))]
        let made_up: Option<bool> = None;
        let safe = match made_up {
            Some(safe) => safe,
            None => rustix::fs::syncfs(&self.dir).is_ok(),
        };
        if !safe {
            self.failed.store(true, std::sync::atomic::Ordering::SeqCst);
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
fn is_local(dir: &std::fs::File) -> bool {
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
}
