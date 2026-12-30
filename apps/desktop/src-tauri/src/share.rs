//! Files handed to FileShare by the operating system: "Open with", "Send to",
//! a drop on the dock icon, a command-line argument, or a share sheet.
//!
//! Desktop launchers pass paths or `file://` URLs as arguments. Phone share
//! sheets run in a separate process (the iOS share extension, the Android
//! share activity) that cannot hand the app a path it may read later, so they
//! copy the shared items into an *inbox* directory first:
//!
//! ```text
//! <inbox>/<batch>/            one directory per share
//! <inbox>/<batch>/<items…>    the shared files and folders
//! <inbox>/<batch>/.fileshare-share.json   optional: {"to": "<contact key>", "failed": 2}
//! <inbox>/<batch>/.ready      written last; batches without it are still being copied
//! ```
//!
//! The app moves finished batches into its own `shared/` directory and opens
//! the send sheet with their items.

use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

/// Marker an inbox writer creates once a batch is complete.
pub const READY_MARKER: &str = ".ready";
/// Optional batch metadata written by the share extension.
pub const META_FILE: &str = ".fileshare-share.json";
/// Environment variable naming the inbox, set by the iOS and Android shells
/// before the Rust library starts.
pub const INBOX_ENV: &str = "FILESHARE_SHARE_INBOX";
/// Staged copies older than this are removed on startup.
const STAGED_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
/// A share that isn't finished, and nothing was added to for so long, was cut off.
const UNFINISHED_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// One share: its items and, when the user picked a contact in the share
/// sheet (iOS/Android direct share), that contact's key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedBatch {
    pub paths: Vec<String>,
    #[serde(default)]
    pub to: Option<String>,
    /// How many more there were that couldn't be read.
    #[serde(default)]
    pub failed: u32,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct BatchMeta {
    to: Option<String>,
    failed: u32,
}

/// Arguments from a launcher, split into `fileshare://` links and local paths.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LaunchArgs {
    pub links: Vec<String>,
    pub paths: Vec<String>,
}

/// Sort launcher arguments. Paths must exist; `file://` URLs become paths.
/// Flags and anything else are ignored.
pub fn classify_args<I: IntoIterator<Item = String>>(args: I) -> LaunchArgs {
    let mut out = LaunchArgs::default();
    for raw in args {
        let arg = raw.trim();
        if arg.is_empty() || arg.starts_with('-') {
            continue;
        }
        if arg.starts_with("fileshare://") {
            out.links.push(arg.to_string());
            continue;
        }
        let path = if arg.starts_with("file://") {
            match url::Url::parse(arg)
                .ok()
                .and_then(|u| u.to_file_path().ok())
            {
                Some(p) => p,
                None => continue,
            }
        } else {
            PathBuf::from(arg)
        };
        if path.exists() {
            let abs = std::fs::canonicalize(&path).unwrap_or(path);
            let s = abs.display().to_string();
            if !out.paths.contains(&s) {
                out.paths.push(s);
            }
        }
    }
    out
}

/// Move every finished batch from `inbox` into `staging` and return them,
/// oldest first. Unfinished batches are left for the next call, unless
/// nothing was added for a day: then the share was cut off.
pub fn drain_inbox(inbox: &Path, staging: &Path) -> Vec<SharedBatch> {
    let Ok(rd) = std::fs::read_dir(inbox) else {
        return Vec::new();
    };
    let changed = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified());
    let mut batches: Vec<(SystemTime, PathBuf)> = Vec::new();
    for dir in rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()) {
        let ready = dir.join(READY_MARKER);
        if ready.is_file() {
            batches.push((changed(&ready).unwrap_or(SystemTime::UNIX_EPOCH), dir));
        } else if changed(&dir).is_ok_and(|t| is_older(t, UNFINISHED_MAX_AGE)) {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    batches.sort();

    let mut out = Vec::new();
    for (_, src) in batches {
        let Some(name) = src.file_name() else {
            continue;
        };
        if std::fs::create_dir_all(staging).is_err() {
            break;
        }
        let mut dest = staging.join(name);
        if dest.exists() {
            dest = staging.join(format!("{}-{}", name.to_string_lossy(), unique_suffix()));
        }
        if move_dir(&src, &dest).is_err() {
            tracing::warn!("cannot stage shared batch {}", src.display());
            continue;
        }
        if let Some(batch) = read_batch(&dest) {
            out.push(batch);
        }
    }
    out
}

/// The items of a staged batch directory.
fn read_batch(dir: &Path) -> Option<SharedBatch> {
    let meta = std::fs::read(dir.join(META_FILE)).ok();
    let meta = meta.and_then(|b| serde_json::from_slice::<BatchMeta>(&b).ok());
    let BatchMeta { to, failed } = meta.unwrap_or_default();
    let to = to.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let mut paths: Vec<String> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name();
            n != READY_MARKER && n != META_FILE
        })
        .map(|e| e.path().display().to_string())
        .collect();
    paths.sort();
    if paths.is_empty() {
        let _ = std::fs::remove_dir_all(dir);
        if failed == 0 {
            return None;
        }
    }
    Some(SharedBatch { paths, to, failed })
}

/// File next to the inbox listing contacts for direct-share suggestions
/// (iOS `INSendMessageIntent` donations, Android sharing shortcuts).
pub const TARGETS_FILE: &str = "share-targets.json";
/// Most contacts offered as direct-share targets.
pub const MAX_TARGETS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareTarget {
    /// The contact's key in the app (`dev:<peer id>`).
    pub key: String,
    pub name: String,
}

/// Write the direct-share targets beside `inbox`, most recent first.
/// Unchanged lists are not rewritten.
pub fn write_share_targets(inbox: &Path, targets: &[ShareTarget]) {
    let Some(dir) = inbox.parent() else { return };
    let list: Vec<&ShareTarget> = targets.iter().take(MAX_TARGETS).collect();
    let Ok(json) = serde_json::to_vec(&list) else {
        return;
    };
    let path = dir.join(TARGETS_FILE);
    if std::fs::read(&path).ok().as_deref() == Some(json.as_slice()) {
        return;
    }
    let tmp = dir.join(format!(".{TARGETS_FILE}.tmp"));
    if std::fs::create_dir_all(dir).is_ok() && std::fs::write(&tmp, &json).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

/// Remove staged batches older than a week; they have been sent or abandoned.
pub fn prune_staging(staging: &Path) {
    let Ok(rd) = std::fs::read_dir(staging) else {
        return;
    };
    for e in rd.filter_map(|e| e.ok()) {
        let changed = e.metadata().and_then(|m| m.modified());
        if changed.is_ok_and(|t| is_older(t, STAGED_MAX_AGE)) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

fn is_older(t: SystemTime, than: Duration) -> bool {
    t.elapsed().is_ok_and(|age| age > than)
}

fn unique_suffix() -> u128 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Rename, or copy and delete when the inbox is on another volume.
fn move_dir(src: &Path, dest: &Path) -> std::io::Result<()> {
    if std::fs::rename(src, dest).is_ok() {
        return Ok(());
    }
    copy_tree(src, dest)?;
    std::fs::remove_dir_all(src)
}

fn copy_tree(src: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let ty = e.file_type()?;
        let to = dest.join(e.file_name());
        if ty.is_dir() {
            copy_tree(&e.path(), &to)?;
        } else if ty.is_file() {
            std::fs::copy(e.path(), &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_links_paths_and_file_urls() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a b.txt");
        std::fs::write(&f, b"x").unwrap();
        let url = url::Url::from_file_path(&f).unwrap().to_string();
        let got = classify_args(vec![
            "--flag".to_string(),
            "fileshare://pair?code=1".to_string(),
            f.display().to_string(),
            url,
            dir.path().join("missing").display().to_string(),
        ]);
        assert_eq!(got.links, vec!["fileshare://pair?code=1"]);
        let canon = std::fs::canonicalize(&f).unwrap().display().to_string();
        assert_eq!(got.paths, vec![canon]);
    }

    #[test]
    fn drains_only_finished_batches_with_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join("inbox");
        let staging = dir.path().join("shared");

        let done = inbox.join("b1");
        std::fs::create_dir_all(done.join("folder")).unwrap();
        std::fs::write(done.join("photo.jpg"), b"jpg").unwrap();
        std::fs::write(done.join("folder").join("n.txt"), b"n").unwrap();
        std::fs::write(done.join(META_FILE), br#"{"to":"peer-key"}"#).unwrap();
        std::fs::write(done.join(READY_MARKER), b"").unwrap();

        let pending = inbox.join("b2");
        std::fs::create_dir_all(&pending).unwrap();
        std::fs::write(pending.join("half.bin"), b"..").unwrap();

        // One that was cut off, two days ago.
        let cut_off = inbox.join("b0");
        std::fs::create_dir_all(&cut_off).unwrap();
        std::fs::write(cut_off.join("half.bin"), b"..").unwrap();
        let then = SystemTime::now() - 2 * UNFINISHED_MAX_AGE;
        let dir = std::fs::File::open(&cut_off).unwrap();
        dir.set_modified(then).unwrap();

        // One where nothing could be read: that's to be said.
        let failed = inbox.join("b3");
        std::fs::create_dir_all(&failed).unwrap();
        std::fs::write(failed.join(META_FILE), br#"{"failed":2}"#).unwrap();
        std::fs::write(failed.join(READY_MARKER), b"").unwrap();

        let mut got = drain_inbox(&inbox, &staging);
        got.sort_by_key(|b| b.failed);
        assert_eq!(got.len(), 2);
        assert_eq!((got[1].failed, got[1].paths.len()), (2, 0));
        assert!(!staging.join("b3").exists());
        assert_eq!(got[0].to.as_deref(), Some("peer-key"));
        assert_eq!(
            got[0].paths,
            vec![
                staging.join("b1").join("folder").display().to_string(),
                staging.join("b1").join("photo.jpg").display().to_string(),
            ]
        );
        assert!(!done.exists());
        assert!(pending.exists() && !cut_off.exists());
        assert!(drain_inbox(&inbox, &staging).is_empty());
        assert_eq!(
            std::fs::read(staging.join("b1").join("photo.jpg")).unwrap(),
            b"jpg"
        );
    }

    #[test]
    fn writes_share_targets_beside_inbox() {
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join("Inbox");
        let targets: Vec<ShareTarget> = (0..10)
            .map(|i| ShareTarget {
                key: format!("dev:{i}"),
                name: format!("P{i}"),
            })
            .collect();
        write_share_targets(&inbox, &targets);
        let got: Vec<ShareTarget> =
            serde_json::from_slice(&std::fs::read(dir.path().join(TARGETS_FILE)).unwrap()).unwrap();
        assert_eq!(got.len(), MAX_TARGETS);
        assert_eq!(got[0].key, "dev:0");
    }

    #[test]
    fn copy_fallback_moves_nested_trees() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("s");
        std::fs::create_dir_all(src.join("x/y")).unwrap();
        std::fs::write(src.join("x/y/z"), b"z").unwrap();
        let dest = dir.path().join("d");
        copy_tree(&src, &dest).unwrap();
        assert_eq!(std::fs::read(dest.join("x/y/z")).unwrap(), b"z");
    }
}
