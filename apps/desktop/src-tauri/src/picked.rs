//! Files chosen in the iOS document picker.
//!
//! The picker hands the app copies in `tmp/<bundle id>-Inbox/`, and iOS
//! empties that directory when it likes: after the next pick, or while the
//! app is in the background. A send that reads them minutes later then finds
//! them gone ("moved or deleted on the sending device"). So the copies are
//! moved into the app's own storage as soon as they are picked:
//!
//! ```text
//! <state>/picked/<batch>/<files…>    one directory per pick
//! ```
//!
//! Files dragged onto the app on iOS and Android that could not be read
//! where they are (a photo, an Android content link) arrive as copies the
//! shell made below `<tmp or cache>/fileshare-dropped/<drop>/`, and are kept
//! the same way.
//!
//! A batch is removed once no unfinished send reads from it (a failed send
//! keeps it, to be retried) and it is old enough that no send sheet still
//! holds it.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

/// Batches nothing uses are kept this long: the send sheet may still hold
/// them, or a transfer that lists no paths may be reading them.
pub const UNUSED_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// True for a copy the iOS document picker left in `<tmp>/<bundle>-Inbox/`.
pub fn is_picker_copy(path: &Path, tmp: &Path) -> bool {
    let Some(inbox) = path.parent() else {
        return false;
    };
    let named_inbox = inbox
        .file_name()
        .is_some_and(|n| n.to_string_lossy().ends_with("-Inbox"));
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    named_inbox && inbox.parent().is_some_and(|t| canon(t) == canon(tmp))
}

/// Where the iOS and Android shells put copies of dropped files, one
/// directory per drop: `<tmp or cache>/fileshare-dropped/<drop>/<file>`, on
/// iOS `…/<drop>/<one for each>/<file>`.
pub const DROP_DIR: &str = "fileshare-dropped";

/// True for a copy a shell made of a dropped file.
pub fn is_drop_copy(path: &Path) -> bool {
    let mut above = path.ancestors().skip(2).take(2);
    above.any(|dir| dir.file_name().is_some_and(|n| n == DROP_DIR))
}

/// Move the picker's copies among `paths` into a new batch under `root`.
/// Other paths, and copies that cannot be moved, come back unchanged.
pub fn claim(paths: Vec<PathBuf>, tmp: &Path, root: &Path) -> Vec<PathBuf> {
    claim_matching(paths, root, |p| is_picker_copy(p, tmp))
}

/// Move the shell's copies of dropped files among `paths` into a new batch
/// under `root`. Other paths come back unchanged.
pub fn claim_dropped(paths: Vec<PathBuf>, root: &Path) -> Vec<PathBuf> {
    claim_matching(paths, root, is_drop_copy)
}

fn claim_matching(
    paths: Vec<PathBuf>,
    root: &Path,
    is_copy: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    if !paths.iter().any(|p| is_copy(p)) {
        return paths;
    }
    let batch = root.join(batch_name());
    if let Err(e) = std::fs::create_dir_all(&batch) {
        tracing::warn!("cannot keep picked files in {}: {e}", batch.display());
        return paths;
    }
    paths
        .into_iter()
        .map(|p| {
            if !is_copy(&p) {
                return p;
            }
            let Some(name) = p.file_name() else { return p };
            let mut dest = batch.join(name);
            let mut n = 1;
            while dest.exists() {
                n += 1;
                let stem = Path::new(name)
                    .file_stem()
                    .unwrap_or(name)
                    .to_string_lossy();
                let ext = Path::new(name)
                    .extension()
                    .map(|e| format!(".{}", e.to_string_lossy()))
                    .unwrap_or_default();
                dest = batch.join(format!("{stem} {n}{ext}"));
            }
            match std::fs::rename(&p, &dest) {
                Ok(()) => dest,
                Err(e) => {
                    tracing::warn!("cannot keep picked file {}: {e}", p.display());
                    p
                }
            }
        })
        .collect()
}

/// The batch directory under `root` that `path` lies in, if any.
pub fn batch_of(path: &Path, root: &Path) -> Option<PathBuf> {
    let rest = path.strip_prefix(root).ok()?;
    rest.components().next().map(|c| root.join(c))
}

/// Remove the batches under `root` that are not `in_use` and older than
/// `max_age`.
pub fn prune(root: &Path, in_use: &HashSet<PathBuf>, max_age: Duration) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    let now = SystemTime::now();
    for e in rd.filter_map(|e| e.ok()) {
        let path = e.path();
        if in_use.contains(&path) {
            continue;
        }
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= max_age);
        if old {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

fn batch_name() -> String {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dirs {
        _keep: tempfile::TempDir,
        tmp: PathBuf,
        inbox: PathBuf,
        root: PathBuf,
    }

    fn dirs() -> Dirs {
        let keep = tempfile::tempdir().unwrap();
        let tmp = keep.path().join("tmp");
        let inbox = tmp.join("io.example.app-Inbox");
        let root = keep.path().join("state/picked");
        std::fs::create_dir_all(&inbox).unwrap();
        Dirs {
            tmp,
            inbox,
            root,
            _keep: keep,
        }
    }

    #[test]
    fn dropped_copies_move_into_app_storage_and_in_place_files_stay() {
        let d = dirs();
        let drop = d.tmp.join(DROP_DIR).join("1F2E");
        std::fs::create_dir_all(&drop).unwrap();
        let copy = drop.join("IMG_0001.heic");
        std::fs::write(&copy, b"photo").unwrap();
        // iOS: each has a folder of its own, and can be a folder itself.
        let album = drop.join("5A6B/Album");
        std::fs::create_dir_all(&album).unwrap();
        std::fs::write(album.join("IMG_0002.heic"), b"another").unwrap();
        // A file opened in place (from Files) is sent from where it is.
        let in_place = d.tmp.join("Documents/film.mov");
        std::fs::create_dir_all(in_place.parent().unwrap()).unwrap();
        std::fs::write(&in_place, b"film").unwrap();
        // Not from any drop.
        let stray = d.tmp.join(DROP_DIR).join("loose.txt");
        std::fs::write(&stray, b"x").unwrap();

        let all = [&copy, &in_place, &stray, &album].map(Clone::clone);
        let out = claim_dropped(all.to_vec(), &d.root);

        assert!(!copy.exists() && !album.exists());
        assert!(out[3].starts_with(&d.root), "{:?}", out[3]);
        assert_eq!(
            std::fs::read(out[3].join("IMG_0002.heic")).unwrap(),
            b"another"
        );
        assert!(out[0].starts_with(&d.root), "{:?}", out[0]);
        assert_eq!(std::fs::read(&out[0]).unwrap(), b"photo");
        assert_eq!(out[1], in_place);
        assert_eq!(out[2], stray);
        assert!(in_place.exists() && stray.exists());
    }

    #[test]
    fn picker_copies_move_into_app_storage_and_other_paths_stay() {
        let d = dirs();
        let picked = d.inbox.join("Mete.mp4");
        std::fs::write(&picked, b"video").unwrap();
        let elsewhere = d.tmp.join("other.txt");
        std::fs::write(&elsewhere, b"x").unwrap();

        let out = claim(vec![picked.clone(), elsewhere.clone()], &d.tmp, &d.root);

        assert!(
            !picked.exists(),
            "iOS may delete the inbox; the file must not stay there"
        );
        assert!(out[0].starts_with(&d.root), "{:?}", out[0]);
        assert_eq!(out[0].file_name().unwrap(), "Mete.mp4");
        assert_eq!(std::fs::read(&out[0]).unwrap(), b"video");
        assert_eq!(out[1], elsewhere);
        // Emptying the inbox, as iOS does, no longer matters.
        std::fs::remove_dir_all(&d.inbox).unwrap();
        assert!(out[0].exists());
    }

    #[test]
    fn picking_the_same_name_again_keeps_both() {
        let d = dirs();
        std::fs::write(d.inbox.join("a.jpg"), b"1").unwrap();
        let first = claim(vec![d.inbox.join("a.jpg")], &d.tmp, &d.root);
        std::fs::write(d.inbox.join("a.jpg"), b"2").unwrap();
        let second = claim(vec![d.inbox.join("a.jpg")], &d.tmp, &d.root);
        assert_ne!(first[0], second[0]);
        assert_eq!(std::fs::read(&first[0]).unwrap(), b"1");
        assert_eq!(std::fs::read(&second[0]).unwrap(), b"2");
    }

    #[test]
    fn nothing_moves_when_no_path_is_a_picker_copy() {
        let d = dirs();
        let plain = d.tmp.join("a.txt");
        std::fs::write(&plain, b"x").unwrap();
        assert_eq!(claim(vec![plain.clone()], &d.tmp, &d.root), vec![plain]);
        assert!(!d.root.exists());
    }

    #[test]
    fn only_unused_old_batches_are_pruned() {
        let d = dirs();
        std::fs::write(d.inbox.join("a"), b"1").unwrap();
        let used = claim(vec![d.inbox.join("a")], &d.tmp, &d.root);
        std::fs::write(d.inbox.join("b"), b"2").unwrap();
        let unused = claim(vec![d.inbox.join("b")], &d.tmp, &d.root);
        let used_batch = batch_of(&used[0], &d.root).unwrap();
        assert_eq!(used_batch, used[0].parent().unwrap());

        let in_use: HashSet<PathBuf> = [used_batch.clone()].into();
        prune(&d.root, &in_use, UNUSED_MAX_AGE);
        assert!(
            unused[0].exists(),
            "a fresh batch may still be in the send sheet"
        );

        prune(&d.root, &in_use, Duration::ZERO);
        assert!(!unused[0].exists());
        assert!(used[0].exists());
    }
}
