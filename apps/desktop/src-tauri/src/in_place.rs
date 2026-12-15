//! Files sent from where they are on iOS, without copying them.
//!
//! The dialog plugin's iOS picker either copies every picked file into the
//! app (a 30 GB video needs 30 GB more space and minutes before anything is
//! sent) or hands back a path the app is not allowed to read. So the iOS
//! shell brings its own picker: it opens the files in place, starts the
//! security-scoped access iOS requires, and returns a bookmark for each.
//!
//! Access lasts until the app quits. Each bookmark is kept in
//! `<state>/access/` so access is taken again at the next launch, before
//! interrupted transfers resume, and dropped once no unfinished send reads
//! the file.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

/// A picked file or folder and the bookmark that reopens it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub path: PathBuf,
    /// Base64 of the bookmark data.
    pub bookmark: String,
}

impl Grant {
    pub fn bookmark_bytes(&self) -> Option<Vec<u8>> {
        base64::engine::general_purpose::STANDARD
            .decode(&self.bookmark)
            .ok()
    }
}

/// Bookmarks no send uses are kept this long: the send sheet may still hold
/// the files.
pub const UNUSED_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

fn entry_name(path: &Path) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut h);
    format!("{:016x}.json", h.finish())
}

/// Remember `grant` under `dir` (one file per picked path).
pub fn save(dir: &Path, grant: &Grant) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let json = serde_json::to_vec(grant).map_err(std::io::Error::other)?;
    let path = dir.join(entry_name(&grant.path));
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(tmp, path)
}

/// Every remembered grant, with the file it is kept in.
pub fn load_all(dir: &Path) -> Vec<(PathBuf, Grant)> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter_map(|p| {
            let g = std::fs::read(&p)
                .ok()
                .and_then(|b| serde_json::from_slice::<Grant>(&b).ok())?;
            Some((p, g))
        })
        .collect()
}

/// Forget grants whose path no send uses (`in_use` says which are) once
/// they are older than `max_age`.
pub fn prune(dir: &Path, in_use: impl Fn(&Path) -> bool, max_age: Duration) {
    let now = SystemTime::now();
    for (file, grant) in load_all(dir) {
        if in_use(&grant.path) {
            continue;
        }
        let old = std::fs::metadata(&file)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= max_age);
        if old {
            let _ = std::fs::remove_file(file);
        }
    }
}

/// Take access to every remembered file again (iOS; nothing elsewhere).
/// Call before the engine resumes transfers.
pub fn restore_all(dir: &Path) {
    for (_, grant) in load_all(dir) {
        let Some(bytes) = grant.bookmark_bytes() else {
            continue;
        };
        match ios::start_access(&bytes) {
            Some(now) if now != grant.path => {
                tracing::warn!(
                    "{} is now at {}; sends name the old place",
                    grant.path.display(),
                    now.display()
                )
            }
            Some(_) => {}
            None => tracing::warn!("lost access to {}", grant.path.display()),
        }
    }
}

/// Ask the iOS shell's picker for files (or one folder). `Err` when there
/// is no such picker (other platforms, or a shell without one); `Ok(None)`
/// when the user cancelled.
pub async fn pick(folder: bool) -> Result<Option<Vec<Grant>>, String> {
    let json = ios::pick(folder).await?;
    let Some(json) = json else { return Ok(None) };
    serde_json::from_str(&json)
        .map(Some)
        .map_err(|e| format!("the file picker answered oddly: {e}"))
}

#[cfg(target_os = "ios")]
mod ios {
    use std::{
        ffi::{c_char, c_void, CStr, OsStr},
        os::unix::ffi::OsStrExt,
        path::PathBuf,
        sync::OnceLock,
    };
    use tokio::sync::oneshot;

    type Done = unsafe extern "C" fn(ctx: *mut c_void, json: *const c_char);
    type PickFn = unsafe extern "C" fn(folder: bool, ctx: *mut c_void, done: Done);

    static PICKER: OnceLock<PickFn> = OnceLock::new();

    /// Called once by the iOS shell at launch with its picker. The picker
    /// answers exactly once through `done`: a JSON array of
    /// `{"path", "bookmark"}`, or null when cancelled.
    #[no_mangle]
    pub extern "C" fn fileshare_set_document_picker(picker: PickFn) {
        let _ = PICKER.set(picker);
    }

    unsafe extern "C" fn done(ctx: *mut c_void, json: *const c_char) {
        let tx = unsafe { Box::from_raw(ctx as *mut oneshot::Sender<Option<String>>) };
        let json = (!json.is_null()).then(|| {
            unsafe { CStr::from_ptr(json) }
                .to_string_lossy()
                .into_owned()
        });
        let _ = tx.send(json);
    }

    pub async fn pick(folder: bool) -> Result<Option<String>, String> {
        let picker = *PICKER.get().ok_or("no in-place picker")?;
        let (tx, rx) = oneshot::channel::<Option<String>>();
        let ctx = Box::into_raw(Box::new(tx)) as *mut c_void;
        unsafe { picker(folder, ctx, done) };
        rx.await
            .map_err(|_| "the file picker went away".to_string())
    }

    /// Resolve a bookmark and start the access it carries. The URL is kept
    /// (never released) so access lasts until the app quits.
    pub fn start_access(bookmark: &[u8]) -> Option<PathBuf> {
        use core_foundation_sys::{base::*, data::*, url::*};
        unsafe {
            let data = CFDataCreate(
                kCFAllocatorDefault,
                bookmark.as_ptr(),
                bookmark.len() as CFIndex,
            );
            if data.is_null() {
                return None;
            }
            let mut stale: Boolean = 0;
            let url = CFURLCreateByResolvingBookmarkData(
                kCFAllocatorDefault,
                data,
                kCFURLBookmarkResolutionWithoutUIMask,
                std::ptr::null(),
                std::ptr::null(),
                &mut stale,
                std::ptr::null_mut(),
            );
            CFRelease(data as CFTypeRef);
            if url.is_null() {
                return None;
            }
            CFURLStartAccessingSecurityScopedResource(url);
            let mut buf = vec![0u8; 4096];
            if CFURLGetFileSystemRepresentation(url, 1, buf.as_mut_ptr(), buf.len() as CFIndex) == 0
            {
                return None;
            }
            let len = buf.iter().position(|&b| b == 0)?;
            Some(PathBuf::from(OsStr::from_bytes(&buf[..len])))
        }
    }
}

#[cfg(not(target_os = "ios"))]
mod ios {
    use std::path::PathBuf;

    pub async fn pick(_folder: bool) -> Result<Option<String>, String> {
        Err("no in-place picker".into())
    }

    pub fn start_access(_bookmark: &[u8]) -> Option<PathBuf> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(path: &str) -> Grant {
        Grant {
            path: PathBuf::from(path),
            bookmark: base64::engine::general_purpose::STANDARD.encode(b"bookmark"),
        }
    }

    #[test]
    fn grants_are_remembered_and_unused_old_ones_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let video = grant("/var/mobile/Library/Mobile Documents/Video 30GB.mov");
        let folder = grant("/var/mobile/Library/Mobile Documents/Holiday");
        let done = grant("/var/mobile/Library/Mobile Documents/sent.txt");
        for g in [&video, &folder, &done] {
            save(dir.path(), g).unwrap();
        }
        // Picking the same file again replaces its entry.
        save(dir.path(), &video).unwrap();
        let mut all: Vec<Grant> = load_all(dir.path()).into_iter().map(|(_, g)| g).collect();
        all.sort_by(|a, b| a.path.cmp(&b.path));
        assert_eq!(all, vec![folder.clone(), video.clone(), done.clone()]);
        assert_eq!(video.bookmark_bytes().unwrap(), b"bookmark");

        // A send reading the video, and one reading a file inside the folder.
        let sources = [video.path.clone(), folder.path.join("a.jpg")];
        let in_use = |p: &Path| sources.iter().any(|s| s.starts_with(p));
        prune(dir.path(), in_use, UNUSED_MAX_AGE);
        assert_eq!(
            load_all(dir.path()).len(),
            3,
            "fresh picks may still be in the send sheet"
        );
        prune(dir.path(), in_use, Duration::ZERO);
        let left: Vec<PathBuf> = load_all(dir.path())
            .into_iter()
            .map(|(_, g)| g.path)
            .collect();
        assert_eq!(left.len(), 2);
        assert!(!left.contains(&done.path));
    }

    #[tokio::test]
    async fn without_the_ios_picker_the_caller_falls_back() {
        assert!(pick(false).await.is_err());
    }
}
