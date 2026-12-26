//! The files a module sees. Everything has its usual path, but only what the
//! user picked is there: the files a module is told to send, and the folders
//! it's told to save to, for as long as it has to do with them. They come and
//! go while it runs, which WASI has no way to do, so here a folder that stands
//! for the whole disk looks up who may go where.
//!
//! FileShare follows links, and looks at what a module made more than once. So
//! modules make none, and don't move any: what a path was found to be, it is.

use super::wasm::State;
use std::{
    collections::HashMap,
    fs, io,
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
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
                DescriptorFlags, DescriptorStat, DescriptorType, ErrorCode, HostDescriptor,
                MetadataHashValue, NewTimestamp, OpenFlags, PathFlags,
            },
        },
        FsResult,
    },
    FsPerms, OpenMode,
};

#[derive(Default)]
pub struct Allowed {
    /// By the path that's shown to the module, for each time it was allowed.
    all: Mutex<HashMap<PathBuf, Vec<Entry>>>,
    /// It has the whole disk.
    everything: AtomicBool,
}

/// The module may use something for as long as this is there.
pub struct Leave {
    of: Arc<Allowed>,
    at: PathBuf,
    entry: u64,
}

#[cfg(test)]
impl Leave {
    pub fn at(&self) -> &Path {
        &self.at
    }
}

impl Drop for Leave {
    fn drop(&mut self) {
        let mut all = self.of.all.lock().unwrap();
        if let Some(here) = all.get_mut(&self.at) {
            here.retain(|e| e.number != self.entry);
            if here.is_empty() {
                all.remove(&self.at);
            }
        }
    }
}

struct Entry {
    number: u64,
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
    pub fn allow(self: &Arc<Self>, path: &Path, write: bool) -> io::Result<(PathBuf, Leave)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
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
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let entry = Entry {
            number,
            dir,
            file,
            write,
        };
        let mut all = self.all.lock().unwrap();
        all.entry(at.clone()).or_default().push(entry);
        let leave = Leave {
            of: self.clone(),
            at: at.clone(),
            entry: number,
        };
        Ok((at, leave))
    }

    pub fn allow_everything(&self) {
        self.everything.store(true, Ordering::Relaxed);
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
        if self.everything.load(Ordering::Relaxed) {
            return whole_disk(&path);
        }
        let all = self.all.lock().unwrap();
        let given = path.ancestors().filter_map(|at| Some((at, all.get(at)?)));
        let given = given.flat_map(|(at, all)| all.iter().map(move |e| (at, e)));
        let here = given.filter_map(|(at, e)| {
            let rest = path.strip_prefix(at).ok()?;
            // By itself, `C:` is a disk again on Windows.
            if !rest.components().all(|c| matches!(c, Component::Normal(_))) {
                return None;
            }
            let rest = match &e.file {
                None if rest.as_os_str().is_empty() => ".",
                None => rest.to_str()?,
                Some(file) if rest.as_os_str().is_empty() => file,
                Some(_) => return None,
            };
            Some((e, rest.to_string()))
        });
        // The closest of those it may change, or else of all.
        let here: Vec<_> = here.collect();
        let best = here.iter().find(|(e, _)| e.write).or(here.first())?;
        Some((best.0.dir.clone(), best.1.clone(), best.0.write))
    }

    /// Where what the module means by this path really is, if it may use it, or
    /// change it.
    pub fn real(&self, path: &Path, change: bool) -> io::Result<PathBuf> {
        let no = || io::Error::from(io::ErrorKind::PermissionDenied);
        let inside = path.to_str().and_then(|p| p.strip_prefix('/'));
        let (dir, rest, write) = inside.and_then(|p| self.find(p)).ok_or_else(no)?;
        // Not through a link either.
        let there = fs::canonicalize(dir.join(rest))?;
        let within = self.everything.load(Ordering::Relaxed) || there.starts_with(&dir);
        match within && write >= change {
            true => Ok(there),
            false => Err(no()),
        }
    }
}

/// Where a path is for a module that has the whole disk.
fn whole_disk(path: &Path) -> Option<(PathBuf, String, bool)> {
    let mut path = outside(path);
    if !path.has_root() {
        // `C:` alone would be the current folder there.
        path.push(std::path::MAIN_SEPARATOR_STR);
    }
    let top = path.ancestors().last().filter(|top| top.is_absolute())?;
    let rest = path.strip_prefix(top).ok()?.to_str()?;
    let rest = match rest {
        "" => ".".into(),
        rest => rest.replace(std::path::MAIN_SEPARATOR, "/"),
    };
    Some((top.into(), rest, true))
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
    /// What it has is all there is: nothing leads out of it.
    fn may_link(&self) -> bool {
        self.desk.files.everything.load(Ordering::Relaxed)
    }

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
                        if $name == "symlink-at" && !s.may_link() {
                            return answer::<$R>(Err(ErrorCode::NotPermitted.into()));
                        }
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
                        let what = s.filesystem().stat_at(same(&from.dir), PathFlags::empty(), from.path.clone()).await;
                        let link = what.is_ok_and(|f| f.type_ == DescriptorType::SymbolicLink);
                        let to = match link && !s.may_link() {
                            true => Err(ErrorCode::NotPermitted.into()),
                            false => s.place(to_dir, to_path),
                        };
                        let r = match to {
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
        let files = Arc::<Allowed>::default();
        let find = |p: &Path| {
            let p = inside(p).unwrap();
            files.find(&p.to_str().unwrap()[1..])
        };
        assert_eq!(find(&at("a.txt")), None);
        let _leave = [("a.txt", false), ("inbox", true), ("inbox", false)]
            .map(|(p, write)| files.allow(&at(p), write).unwrap());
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

        // What it may have FileShare send.
        fs::write(at("secret"), "s").unwrap();
        let may = |p: &str, change| files.real(&inside(&at(p)).unwrap(), change).ok();
        let real = |p: &str| may(p, false);
        assert_eq!(real("a.txt"), Some(at("a.txt")));
        assert_eq!(may("a.txt", true), None);
        assert_eq!(may("inbox/sub", true), Some(at("inbox").join("sub")));
        assert_eq!(real("inbox/sub"), Some(at("inbox").join("sub")));
        assert_eq!(real("secret"), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(at("secret"), at("inbox/link")).unwrap();
            assert_eq!(real("inbox/link"), None);
        }
        files.allow_everything();
        assert_eq!(real("secret"), Some(at("secret")));
        assert_eq!(whole_disk(Path::new("/")).is_some(), cfg!(unix));
    }

    /// Every path of up to 5 parts, from the folder with what's allowed.
    #[test]
    fn no_path_leaves_what_was_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let (inbox, file) = (root.join("inbox"), root.join("a.txt"));
        fs::create_dir(&inbox).unwrap();
        fs::write(&file, "a").unwrap();
        let files = Arc::<Allowed>::default();
        let _leave = [(&file, false), (&inbox, true)].map(|(p, w)| files.allow(p, w).unwrap());
        let top = inside(&root).unwrap();
        let mut found = (0, 0);
        let mut paths = vec![top.to_str().unwrap()[1..].to_string()];
        for _ in 0..5 {
            let parts = ["inbox", "a.txt", "x", "..", ".", "", r"..\..", "/", "C:"];
            let longer = |p: &String| parts.map(|part| format!("{p}/{part}"));
            paths = paths.iter().flat_map(longer).collect();
            for path in &paths {
                let Some((dir, rest, write)) = files.find(path) else {
                    continue;
                };
                let rest = Path::new(&rest);
                let plain = |c| matches!(c, Component::CurDir | Component::Normal(_));
                assert!(rest.components().all(plain), "{path:?}: {rest:?}");
                match write {
                    true => assert_eq!(dir, inbox, "{path:?}"),
                    false => assert_eq!(dir.join(rest), file, "{path:?}"),
                }
                match write {
                    true => found.0 += 1,
                    false => found.1 += 1,
                }
            }
        }
        assert!(found.0 > 100 && found.1 > 1, "{found:?}");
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
        // To a module that has the whole disk.
        for (path, top, rest) in [
            ("/C:/a/b", r"C:\", "a/b"),
            ("/C:", r"C:\", "."),
            ("/UNC/server/share/a", r"\\server\share\", "a"),
        ] {
            let found = whole_disk(Path::new(path));
            assert_eq!(found, Some((top.into(), rest.into(), true)));
        }
    }
}
