//! The files a module sees. Everything has its usual path, but only what the
//! user picked is there: the files a module is told to send, and the folders
//! it's told to save to. They're added while it runs, which WASI has no way
//! to do, so here a folder that stands for the whole disk looks up who may go
//! where.

use super::wasm::State;
use std::{
    fs, io,
    path::{Component, Path, PathBuf},
    sync::Mutex,
};
use wasmtime::{
    component::{Linker, Resource},
    StoreContextMut,
};
use wasmtime_wasi::{
    filesystem::{Descriptor, Dir, WasiFilesystemView},
    p2::{
        bindings::filesystem::{
            preopens,
            types::{
                DescriptorFlags, DescriptorStat, ErrorCode, HostDescriptor, MetadataHashValue,
                NewTimestamp, OpenFlags, PathFlags,
            },
        },
        FsResult,
    },
    FsPerms, OpenMode,
};

#[derive(Default)]
pub struct Allowed(Mutex<Vec<Entry>>);

struct Entry {
    /// As it's shown to the module.
    at: PathBuf,
    /// The folder it's in, or that it is.
    dir: PathBuf,
    /// Only this in `dir`.
    file: Option<String>,
    write: bool,
}

/// A path as a module writes it.
#[cfg(not(windows))]
pub fn inside(path: &Path) -> io::Result<PathBuf> {
    std::path::absolute(path)
}

/// `C:\a\b` is `/C:/a/b` inside, and `\\server\share` is `/UNC/server/share`.
#[cfg(windows)]
pub fn inside(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let path = path.to_str().ok_or(io::ErrorKind::InvalidFilename)?;
    // `fs::canonicalize` writes `\\?\C:\a\b` and `\\?\UNC\server\share`.
    let path = match (path.strip_prefix(r"\\?\"), path.strip_prefix(r"\\")) {
        (Some(path), _) => path.to_string(),
        (None, Some(share)) => format!(r"UNC\{share}"),
        (None, None) => path.to_string(),
    };
    Ok(format!("/{}", path.replace('\\', "/")).into())
}

/// The reverse of [`inside`].
pub fn outside(path: &Path) -> PathBuf {
    #[cfg(windows)]
    if let Some(path) = path.to_str().and_then(|p| p.strip_prefix('/')) {
        let path = path.replace('/', "\\");
        return match path.strip_prefix(r"UNC\") {
            Some(share) => format!(r"\\{share}").into(),
            None => path.into(),
        };
    }
    path.into()
}

impl Allowed {
    /// Let the module use `path`, and what's in it. What it is there.
    pub fn allow(&self, path: &Path, write: bool) -> io::Result<PathBuf> {
        let at = inside(path)?;
        // Where it really is: nothing else gets reached through links.
        let real = fs::canonicalize(path)?;
        let (dir, file) = match real.is_dir() {
            true => (real, None),
            false => {
                let name = real.file_name().and_then(|n| n.to_str());
                let name = name.ok_or(io::ErrorKind::InvalidFilename)?.to_string();
                let parent = real.parent().ok_or(io::ErrorKind::NotFound)?;
                (parent.to_path_buf(), Some(name))
            }
        };
        let mut all = self.0.lock().unwrap();
        all.retain(|e| e.at != at || (e.write && !write));
        all.push(Entry {
            at: at.clone(),
            dir,
            file,
            write,
        });
        Ok(at)
    }

    /// Where `path`, from the top of the disk, really is: a folder, what in
    /// it, and whether it may be changed.
    fn find(&self, path: &str) -> Option<(PathBuf, String, bool)> {
        // Not `join`: on Windows `C:/a` would replace the `/`.
        let path = PathBuf::from(format!("/{path}"));
        let plain = |c| matches!(c, Component::RootDir | Component::Normal(_));
        if !path.components().all(plain) {
            return None;
        }
        let all = self.0.lock().unwrap();
        let here = all.iter().filter_map(|e| {
            let rest = path.strip_prefix(&e.at).ok()?;
            let rest = match &e.file {
                None if rest.as_os_str().is_empty() => ".",
                None => rest.to_str()?,
                Some(file) if rest.as_os_str().is_empty() => file,
                Some(_) => return None,
            };
            Some((e, rest.to_string()))
        });
        let best = here.max_by_key(|(e, _)| (e.write, e.at.as_os_str().len()));
        best.map(|(e, rest)| (e.dir.clone(), rest, e.write))
    }
}

type Handle = Resource<Descriptor>;
type Answer<T> = wasmtime::Result<(Result<T, ErrorCode>,)>;

fn answer<T>(r: FsResult<T>) -> Answer<T> {
    Ok((match r {
        Ok(v) => Ok(v),
        Err(e) => Err(e.downcast()?),
    },))
}

/// What `path` in the folder `dir` stands for. If that's another folder it's
/// a new handle, to be closed again.
struct Place {
    dir: Handle,
    path: String,
    new: bool,
}

impl State {
    fn place(&mut self, dir: Handle, path: String) -> FsResult<Place> {
        if Some(dir.rep()) != self.root {
            let new = false;
            return Ok(Place { dir, path, new });
        }
        let found = self.desk.files.find(&path);
        let (at, path, write) = found.ok_or(ErrorCode::NoEntry)?;
        let (perms, mode) = match write {
            true => (FsPerms::ReadWrite, OpenMode::READ | OpenMode::WRITE),
            false => (FsPerms::ReadOnly, OpenMode::READ),
        };
        let at = open_folder(&at).map_err(ErrorCode::from)?;
        let at = Descriptor::Dir(Dir::new(at, perms, mode, true));
        Ok(Place {
            dir: self.table.push(at)?,
            path,
            new: true,
        })
    }

    fn done(&mut self, place: Place) {
        if place.new {
            let _ = self.table.delete(place.dir);
        }
    }
}

fn open_folder(path: &Path) -> io::Result<fs::File> {
    #[cfg(not(windows))]
    return fs::File::open(path);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let mut how = fs::OpenOptions::new();
        how.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
        how.open(path)
    }
}

fn same(h: &Handle) -> Handle {
    Resource::new_borrow(h.rep())
}

/// Every function that takes a path, looking it up first.
pub fn add_to_linker(l: &mut Linker<State>) -> wasmtime::Result<()> {
    let mut i = l.instance("wasi:filesystem/preopens@0.2.12")?;
    i.func_wrap(
        "get-directories",
        |mut c: StoreContextMut<State>, (): ()| {
            let s = c.data_mut();
            let all = preopens::Host::get_directories(&mut s.filesystem())?;
            let root = all.iter().find(|(_, name)| name == "/");
            s.root = root.map(|(dir, _)| dir.rep());
            Ok((all,))
        },
    )?;

    let mut i = l.instance("wasi:filesystem/types@0.2.12")?;
    // `name(dir, before..., path, after...)`
    macro_rules! with_path {
        ($name:literal, $call:ident, ($($a:ident: $A:ty),*), ($($b:ident: $B:ty),*), $R:ty) => {
            i.func_wrap_async(
                concat!("[method]descriptor.", $name),
                |mut c: StoreContextMut<State>, (dir, $($a,)* path, $($b,)*): (Handle, $($A,)* String, $($B,)*)| {
                    Box::new(async move {
                        let s = c.data_mut();
                        let p = match s.place(dir, path) {
                            Ok(p) => p,
                            Err(e) => return answer::<$R>(Err(e)),
                        };
                        let r = s.filesystem().$call(same(&p.dir), $($a,)* p.path.clone(), $($b),*).await;
                        s.done(p);
                        answer(r)
                    })
                },
            )?;
        };
    }
    with_path!("create-directory-at", create_directory_at, (), (), ());
    with_path!("stat-at", stat_at, (how: PathFlags), (), DescriptorStat);
    with_path!("set-times-at", set_times_at, (how: PathFlags), (read: NewTimestamp, changed: NewTimestamp), ());
    with_path!("open-at", open_at, (how: PathFlags), (open: OpenFlags, flags: DescriptorFlags), Handle);
    with_path!("readlink-at", readlink_at, (), (), String);
    with_path!("remove-directory-at", remove_directory_at, (), (), ());
    with_path!("unlink-file-at", unlink_file_at, (), (), ());
    with_path!("metadata-hash-at", metadata_hash_at, (how: PathFlags), (), MetadataHashValue);
    with_path!("symlink-at", symlink_at, (to: String), (), ());

    // From one place to another.
    macro_rules! with_two {
        ($name:literal, $call:ident, ($($a:ident: $A:ty),*)) => {
            i.func_wrap_async(
                concat!("[method]descriptor.", $name),
                |mut c: StoreContextMut<State>, (dir, $($a,)* path, to_dir, to_path): (Handle, $($A,)* String, Handle, String)| {
                    Box::new(async move {
                        let s = c.data_mut();
                        let from = match s.place(dir, path) {
                            Ok(p) => p,
                            Err(e) => return answer(Err(e)),
                        };
                        let r = match s.place(to_dir, to_path) {
                            Ok(to) => {
                                let r = s.filesystem().$call(same(&from.dir), $($a,)* from.path.clone(), same(&to.dir), to.path.clone()).await;
                                s.done(to);
                                r
                            }
                            Err(e) => Err(e),
                        };
                        s.done(from);
                        answer(r)
                    })
                },
            )?;
        };
    }
    with_two!("rename-at", rename_at, ());
    with_two!("link-at", link_at, (how: PathFlags));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_was_allowed_is_found() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let at = |p: &str| root.join(p);
        fs::create_dir_all(at("inbox/sub")).unwrap();
        fs::write(at("a.txt"), "a").unwrap();
        let files = Allowed::default();
        let find = |p: &Path| {
            let p = inside(p).unwrap();
            files.find(&p.to_str().unwrap()[1..])
        };
        assert_eq!(find(&at("a.txt")), None);
        files.allow(&at("a.txt"), false).unwrap();
        files.allow(&at("inbox"), true).unwrap();
        let file = (root.clone(), "a.txt".into(), false);
        assert_eq!(find(&at("a.txt")), Some(file));
        let inbox = (at("inbox"), "sub/x".into(), true);
        assert_eq!(find(&at("inbox").join("sub").join("x")), Some(inbox));
        assert_eq!(find(&at("inbox")), Some((at("inbox"), ".".into(), true)));
        for no in ["", "b.txt", "a.txt/b", "inbox2"] {
            assert_eq!(find(&at(no)), None, "{no}");
        }
        let up = format!("{}/../a.txt", inside(&at("inbox")).unwrap().display());
        assert_eq!(files.find(&up[1..]), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_paths_go_in_and_out() {
        for (path, within) in [
            (r"C:\a\b", "/C:/a/b"),
            (r"\\server\share\a", "/UNC/server/share/a"),
        ] {
            assert_eq!(inside(Path::new(path)).unwrap(), Path::new(within));
            assert_eq!(outside(Path::new(within)), Path::new(path));
        }
        for (path, within) in [
            (r"\\?\C:\a", "/C:/a"),
            (r"\\?\UNC\server\share", "/UNC/server/share"),
        ] {
            assert_eq!(inside(Path::new(path)).unwrap(), Path::new(within));
        }
    }
}
