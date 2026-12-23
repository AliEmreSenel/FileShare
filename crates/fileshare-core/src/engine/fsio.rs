//! Positional file I/O and destination helpers.

use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

pub fn write_at(f: &File, buf: &[u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.write_all_at(buf, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            let n = f.seek_write(&buf[done..], off + done as u64)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            done += n;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        use io::{Seek, Write};
        let mut f = f;
        f.seek(io::SeekFrom::Start(off))?;
        f.write_all(buf)
    }
}

pub fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        f.read_exact_at(buf, off)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            let n = f.seek_read(&mut buf[done..], off + done as u64)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            done += n;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        use io::{Read, Seek};
        let mut f = f;
        f.seek(io::SeekFrom::Start(off))?;
        f.read_exact(buf)
    }
}

/// `path`, or `name (1).ext`, `name (2).ext` ... — the first that doesn't exist.
/// Received files never overwrite anything.
pub fn unique_path(path: &Path) -> PathBuf {
    if !path.exists() {
        return path.to_path_buf();
    }
    let parent = path.parent().unwrap_or(Path::new(""));
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|s| s.to_str());
    for i in 1.. {
        let name = match ext {
            Some(e) => format!("{stem} ({i}).{e}"),
            None => format!("{stem} ({i})"),
        };
        let p = parent.join(name);
        if !p.exists() {
            return p;
        }
    }
    unreachable!()
}

/// Apply advisory metadata. Never sets setuid/setgid/sticky, never makes a
/// file group/world-writable.
pub fn apply_metadata(path: &Path, mode: Option<u32>, mtime: Option<i64>) {
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let m = (m & 0o755) | 0o600;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(m));
    }
    #[cfg(not(unix))]
    let _ = mode;
    if let Some(t) = mtime.filter(|t| *t >= 0) {
        if let Ok(f) = File::options().write(true).open(path) {
            let _ =
                f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t as u64));
        }
    }
}

/// Make a rename or create in `dir` durable (no-op where unsupported).
pub fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Out of disk space or over quota.
pub fn is_storage_full(e: &io::Error) -> bool {
    // Not every version of Rust or system maps these to the kinds.
    const CODES: &[i32] = if cfg!(unix) {
        &[28, 122]
    } else if cfg!(windows) {
        &[39, 112]
    } else {
        &[]
    };
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    ) || e.raw_os_error().is_some_and(|c| CODES.contains(&c))
}

/// Where iOS keeps an app's data container: `/<root>/<UUID>/…`.
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
const IOS_CONTAINERS: &str = "var/mobile/Containers/Data/Application";

/// iOS gives an app a new data container path (a new UUID) on every install
/// and update and moves its files there, so paths saved before still name
/// the old one. `path` inside an earlier container of the app whose
/// container is now `home` becomes the same path inside `home`.
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
pub fn into_container(path: &Path, home: &Path) -> Option<PathBuf> {
    fn split(p: &Path) -> Option<(&str, &Path)> {
        // `/var` and `/private/var` name the same place.
        let p = p
            .strip_prefix("/private")
            .or_else(|_| p.strip_prefix("/"))
            .ok()?;
        let mut rest = p.strip_prefix(IOS_CONTAINERS).ok()?.components();
        let uuid = rest.next()?.as_os_str().to_str()?;
        Some((uuid, rest.as_path()))
    }
    let (old, inside) = split(path)?;
    let (now, _) = split(home)?;
    (old != now).then(|| home.join(inside))
}

/// `path`, moved into the app's current container on iOS (see
/// [`into_container`]); unchanged elsewhere.
pub fn relocated(path: PathBuf) -> PathBuf {
    #[cfg(target_os = "ios")]
    if let Some(home) = std::env::var_os("HOME") {
        if let Some(moved) = into_container(&path, Path::new(&home)) {
            return moved;
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_the_app_into_its_new_ios_container() {
        let home = Path::new("/private/var/mobile/Containers/Data/Application/NEW-UUID");
        let old = Path::new(
            "/private/var/mobile/Containers/Data/Application/OLD-UUID/Library/picked/1/a b.mp4",
        );
        assert_eq!(
            into_container(old, home),
            Some(PathBuf::from(
                "/private/var/mobile/Containers/Data/Application/NEW-UUID/Library/picked/1/a b.mp4"
            ))
        );
        // `/var` and `/private/var` name the same place.
        let short = Path::new("/var/mobile/Containers/Data/Application/OLD-UUID/Documents");
        assert_eq!(into_container(short, home), Some(home.join("Documents")));
        // Already current, elsewhere on the phone, or not on iOS at all.
        assert_eq!(into_container(&home.join("tmp/x"), home), None);
        assert_eq!(
            into_container(
                Path::new("/private/var/mobile/Containers/Shared/AppGroup/G/Inbox/x"),
                home
            ),
            None
        );
        assert_eq!(into_container(old, Path::new("/home/user")), None);
        assert_eq!(into_container(Path::new("/home/user/a"), home), None);
    }
}
