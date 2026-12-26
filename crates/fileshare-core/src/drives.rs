//! Drives and network shares, which may be away. An empty folder can be all
//! that's left of one: as if everything on it had been deleted.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::RwLock,
};

/// Those that files were sent from or received on: where each is when it's
/// there, and whether to wait for it when it isn't.
#[derive(Debug, Default)]
pub struct Drives {
    known: RwLock<BTreeMap<PathBuf, bool>>,
    picked: Option<PathBuf>,
}

impl Drives {
    /// `picked`: see [`NodeConfig`](crate::engine::NodeConfig::picked).
    pub fn new(known: impl IntoIterator<Item = (PathBuf, bool)>, picked: Option<PathBuf>) -> Self {
        let known = RwLock::new(known.into_iter().collect());
        Self { known, picked }
    }

    /// Whether this doesn't come back once it's gone.
    pub fn once(&self, path: &Path) -> bool {
        self.picked.as_ref().is_some_and(|all| {
            // A path to send leads through no links.
            let real = || all.canonicalize().is_ok_and(|all| path.starts_with(all));
            path.starts_with(all) || real()
        })
    }

    pub fn all(&self) -> Vec<(PathBuf, bool)> {
        let known = self.known.read().unwrap();
        known
            .iter()
            .map(|(at, waits)| (at.clone(), *waits))
            .collect()
    }

    /// Remember what this is on, or would be. Whether that's news.
    pub fn note(&self, path: &Path) -> bool {
        let here = path.ancestors().find_map(|p| p.canonicalize().ok());
        here.and_then(|here| drive_of(&here))
            .is_some_and(|at| self.known.write().unwrap().insert(at, true) != Some(true))
    }

    /// The one to wait for that this belongs on, if that isn't there.
    pub fn away(&self, path: &Path) -> Option<PathBuf> {
        self.on(path, true)
    }

    /// Whether this may be on one that isn't there, whoever waits for that.
    pub fn may_have(&self, path: &Path) -> bool {
        self.on(path, false).is_some()
    }

    fn on(&self, path: &Path, waits: bool) -> Option<PathBuf> {
        // Not while a disk may take its time.
        let known = self.known.read().unwrap();
        let on = known.iter().filter(|(_, waited)| **waited || !waits);
        let on = on.map(|(at, _)| at).filter(|at| path.starts_with(at));
        let on: Vec<_> = on.cloned().collect();
        drop(known);
        on.into_iter().find(|at| !is_there(at))
    }

    /// Its user goes on without it. Whether there was one.
    pub fn forget(&self, path: &Path) -> bool {
        let away = self.away(path);
        away.is_some_and(|at| self.known.write().unwrap().insert(at, false).is_some())
    }
}

/// Which disk that's on.
#[cfg(unix)]
fn disk(at: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    #[cfg(test)]
    if tests::is_drive(at) {
        return Some(u64::MAX);
    }
    Some(at.metadata().ok()?.dev())
}

/// None if it's on the same disk as the system.
#[cfg(unix)]
fn drive_of(path: &Path) -> Option<PathBuf> {
    let on = disk(path)?;
    let at = path
        .ancestors()
        .take_while(|p| disk(p) == Some(on))
        .last()?;
    at.parent().map(|_| at.into())
}

/// Or someone uses the folder for something else by now.
#[cfg(unix)]
fn is_there(drive: &Path) -> bool {
    let on = disk(drive);
    let used = || drive.read_dir().is_ok_and(|mut all| all.next().is_some());
    on.is_some() && (on != drive.parent().and_then(disk) || used())
}

/// A letter, or a share.
#[cfg(not(unix))]
fn drive_of(path: &Path) -> Option<PathBuf> {
    use std::path::Component::{Prefix, RootDir};
    let root = path.components();
    let root: PathBuf = root
        .take_while(|c| matches!(c, Prefix(_) | RootDir))
        .collect();
    root.has_root().then_some(root)
}

#[cfg(not(unix))]
fn is_there(drive: &Path) -> bool {
    drive.exists()
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;

    /// Tests can't mount any. So it's one if a file says so that's called the
    /// same, unless what's on it is `away`.
    pub fn is_drive(at: &Path) -> bool {
        let is = |at: &&Path| at.parent().is_some() && at.with_extension("drive").exists();
        let drive = at.ancestors().find(is);
        drive.is_some_and(|at| at.exists() && !at.with_file_name("away").exists())
    }

    #[test]
    fn an_empty_folder_isnt_a_drive() {
        let dir = tempfile::tempdir().unwrap();
        let at = |path: &str| dir.path().canonicalize().unwrap().join(path);
        std::fs::create_dir_all(at("usb/photos")).unwrap();
        let drives = Drives::default();
        drives.note(&at("usb/photos"));
        let all = drives.all();
        assert!(!all.contains(&(at("usb"), true)));
        std::fs::write(at("usb.drive"), "").unwrap();
        assert!(drives.note(&at("usb/photos/new/one")));
        assert!(!drives.note(&at("usb")));
        assert_eq!(drives.away(&at("usb/photos")), None);
        std::fs::rename(at("usb"), at("away")).unwrap();
        for left in ["nothing", "an empty folder"] {
            let away = [at("usb"), at("usb/photos")].map(|p| drives.away(&p));
            assert_eq!(away, [Some(at("usb")), Some(at("usb"))], "{left}");
            std::fs::create_dir_all(at("usb")).unwrap();
        }
        assert_eq!(drives.away(&at("other")), None);
        std::fs::create_dir(at("usb/other")).unwrap();
        assert_eq!(drives.away(&at("usb/photos")), None);
        std::fs::remove_dir(at("usb/other")).unwrap();
        // As it was before, once its user doesn't want to wait for it.
        assert!(drives.forget(&at("usb/photos")));
        let drives = Drives::new(drives.all(), None);
        assert_eq!(drives.away(&at("usb/photos")), None);
        // What's left there is still to be deleted one day.
        assert!(drives.may_have(&at("usb/photos")));
        std::fs::remove_dir_all(at("usb")).unwrap();
        std::fs::rename(at("away"), at("usb")).unwrap();
        assert!(!drives.may_have(&at("usb/photos")));
        assert!(drives.note(&at("usb")));
    }
}
