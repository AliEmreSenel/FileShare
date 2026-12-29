//! Positional file I/O and destination helpers.

#[cfg(all(test, target_os = "linux"))]
use super::disk;
#[cfg(kani)]
use super::small::BTreeMap;
use crate::{
    manifest::{shorten, MAX_COMPONENT_BYTES},
    Result,
};
#[cfg(not(kani))]
use std::collections::BTreeMap;
use std::{
    collections::HashSet,
    ffi::OsString,
    fs::File,
    io::{self, Read as _},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, MutexGuard},
    thread::available_parallelism,
    time::{Duration, Instant, UNIX_EPOCH},
};

/// Where a file can't be read or written at an offset in one go, nobody else
/// may move it in between.
#[cfg(not(any(unix, windows)))]
static SEEKING: Mutex<()> = Mutex::new(());

pub fn write_at(f: &File, buf: &[u8], off: u64) -> io::Result<()> {
    #[cfg(all(test, target_os = "linux"))]
    disk::waits();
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
        let _turn = SEEKING.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = f;
        f.seek(io::SeekFrom::Start(off))?;
        f.write_all(buf)
    }
}

pub fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
    #[cfg(all(test, target_os = "linux"))]
    disk::waits();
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
        let _turn = SEEKING.lock().unwrap_or_else(|e| e.into_inner());
        let mut f = f;
        f.seek(io::SeekFrom::Start(off))?;
        f.read_exact(buf)
    }
}

/// Something is there. Links that lead nowhere are something too.
fn taken(path: &Path) -> bool {
    #[cfg(all(test, target_os = "linux"))]
    disk::waits();
    std::fs::symlink_metadata(path).is_ok()
}

/// A name for a received file, where nothing is yet. Nobody else is given it as
/// long as this is held, however long the disk takes to move the file there.
#[derive(Debug)]
pub struct Spot(PathBuf);

/// Those that are held, by what they're called where capitals make no
/// difference.
static GIVEN: LazyLock<Mutex<BTreeMap<String, OsString>>> = LazyLock::new(Mutex::default);

impl Spot {
    fn given() -> MutexGuard<'static, BTreeMap<String, OsString>> {
        GIVEN.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn key(at: &Path) -> String {
        at.to_string_lossy().to_lowercase()
    }

    /// At `path`, or `name (1).ext`, `name (2).ext` ..., the first that's free.
    /// Nothing for the moment, if another differs only in capitals: whether
    /// that's the same here shows once it's there.
    pub fn at(path: &Path) -> Option<Self> {
        for at in (0..).map(|n| nth(path, n)).filter(|at| !taken(at)) {
            let (key, mut given) = (Self::key(&at), Self::given());
            match given.get(&key) {
                Some(other) if other == at.as_os_str() => continue,
                Some(_) => return None,
                None => given.insert(key, at.clone().into()),
            };
            drop(given);
            let spot = Self(at);
            // Whoever had it before may be there by now.
            if !taken(&spot.0) {
                return Some(spot);
            }
        }
        unreachable!("there's always a next number")
    }

    /// Move a file there. Nothing if there's something after all.
    pub fn fill(&self, from: &Path, over: &dyn Fn() -> bool) -> io::Result<Option<&Path>> {
        if taken(&self.0) {
            return Ok(None);
        }
        match rename(from, &self.0, over) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
            done => done.map(|()| Some(&*self.0)),
        }
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    #[cfg(kani)]
    pub fn known(at: &str) -> Self {
        Self(at.into())
    }
}

impl Drop for Spot {
    fn drop(&mut self) {
        Self::given().remove(&Self::key(&self.0));
    }
}

/// This name, or another one for each number.
fn nth(path: &Path, n: u64) -> PathBuf {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    match n {
        0 => path.to_path_buf(),
        _ => path.with_file_name(shorten(name, &format!(" ({n})"), MAX_COMPONENT_BYTES)),
    }
}

/// Move the file `from` to `path`, or the first name like it that's free:
/// received files never overwrite anything.
pub fn place(from: &Path, path: &Path) -> Result<PathBuf> {
    loop {
        if let Some(spot) = Spot::at(path) {
            if let Some(at) = spot.fill(from, &|| false)? {
                return Ok(at.to_path_buf());
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Where a file is on its way from one disk to `to`, on another: the same place
/// each time, so that one that's cut short is written over, and nobody else's.
fn near(from: &Path, to: &Path) -> PathBuf {
    let from = blake3::hash(from.as_os_str().as_encoded_bytes());
    to.with_file_name(format!(".fileshare-{from}"))
}

/// Only one at a time on each disk: that's what they're best at, and it takes no
/// more room than it has to.
pub(super) struct Turn(pub(super) Option<u64>);

impl Turn {
    fn taken() -> MutexGuard<'static, HashSet<Option<u64>>> {
        static TAKEN: LazyLock<Mutex<HashSet<Option<u64>>>> = LazyLock::new(Mutex::default);
        TAKEN.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn on(disk: Option<u64>, over: &dyn Fn() -> bool) -> io::Result<Self> {
        while !Self::taken().insert(disk) {
            if over() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(Self(disk))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        Self::taken().remove(&self.0);
    }
}

/// A bit at a time, unless it's `over`.
fn copy(from: &Path, to: &Path, over: &dyn Fn() -> bool) -> io::Result<()> {
    let _one = Turn::on(to.parent().and_then(crate::drives::disk), over)?;
    let (from, mut to) = (File::open(from)?, File::create(to)?);
    while io::copy(&mut (&from).take(64 << 20), &mut to)? > 0 {
        if over() {
            return Err(io::ErrorKind::Interrupted.into());
        }
    }
    to.sync_all()
}

/// Not if something is there, also since a moment ago. Some systems find it under other names too, so
/// it's they who say that, if they can.
fn rename_only(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::{fs, io::Errno};
        match fs::renameat_with(fs::CWD, from, fs::CWD, to, fs::RenameFlags::NOREPLACE) {
            Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => {}
            done => return Ok(done?),
        }
    }
    link_only(from, to)
}

/// The same for disks that can't do that by themselves.
fn link_only(from: &Path, to: &Path) -> io::Result<()> {
    use io::ErrorKind::{AlreadyExists, CrossesDevices, NotFound};
    let linked = std::fs::hard_link(from, to);
    match linked.as_ref().map_err(|e| e.kind()) {
        Ok(()) => leave(from, to),
        Err(AlreadyExists | CrossesDevices) => linked,
        // A disk that can do neither, or it's a folder.
        Err(_) => match std::fs::symlink_metadata(to) {
            Ok(_) => Err(AlreadyExists.into()),
            Err(e) if e.kind() == NotFound => std::fs::rename(from, to),
            Err(e) => Err(e),
        },
    }
}

/// It's in both places. Only in the last one once it stays there after a crash, or else in the first.
fn leave(from: &Path, to: &Path) -> io::Result<()> {
    // The folders it's in may be new as well.
    let safe = to.parent().map_or(Ok(()), sync_dirs);
    // It's done, also if that can't be deleted.
    let _ = std::fs::remove_file(if safe.is_ok() { from } else { to });
    safe
}

/// Move a file, also to another disk: a folder can be a link to one. It's not
/// there under its name before all of it is, and it's never in neither place.
/// Unless it's `over` before that.
fn rename(from: &Path, to: &Path, over: &dyn Fn() -> bool) -> io::Result<()> {
    #[cfg(all(test, target_os = "linux"))]
    disk::waits();
    match rename_only(from, to) {
        Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {}
        done => return done,
    }
    let near = near(from, to);
    let moved = copy(from, &near, over).and_then(|()| rename_only(&near, to));
    if moved.is_err() {
        let _ = std::fs::remove_file(&near);
    }
    moved?;
    leave(from, to)
}

/// Do `it` with each, many at once: the disk takes hardly longer to make many
/// files durable than one.
pub fn at_once<T: Sync, R: Send>(all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
    in_threads(64, all, it)
}

/// Do `it` with each: many at once if the first shows that each waits for a
/// server, on a network drive. Not if it's quicker than a thread, or takes long.
pub fn as_it_waits<T: Sync, R: Send>(all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let Some((first, rest)) = all.split_first() else {
        return Vec::new();
    };
    let started = Instant::now();
    let first = it(first);
    let waits = Duration::from_micros(200)..Duration::from_millis(100);
    let n = if waits.contains(&started.elapsed()) {
        64
    } else {
        1
    };
    let mut done = vec![first];
    done.extend(in_threads(n, rest, it));
    done
}

/// Do `it` with each, as many at once as there are processors.
pub fn on_all_processors<T: Sync, R: Send>(all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
    in_threads(available_parallelism().map_or(1, |n| n.get()), all, it)
}

fn in_threads<T: Sync, R: Send>(n: usize, all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
    // A thread costs more than it saves in a browser. Tests that go through
    // all there is need one order.
    let alone = cfg!(any(test, target_os = "wasi")) || all.len() == 1;
    let n = if alone { 1 } else { n };
    let each = |some: &[T]| -> Vec<R> { some.iter().map(&it).collect() };
    std::thread::scope(|s| {
        let start = |some| {
            let own = std::thread::Builder::new();
            let own = (n > 1).then(|| own.spawn_scoped(s, move || each(some)));
            (some, own.and_then(|t| t.ok()))
        };
        let parts = all.chunks(all.len().div_ceil(n).max(1));
        let parts: Vec<_> = parts.map(start).collect();
        let done = |(some, own): (&[T], Option<std::thread::ScopedJoinHandle<_>>)| {
            own.and_then(|own| own.join().ok())
                .unwrap_or_else(|| each(some))
        };
        parts.into_iter().flat_map(done).collect()
    })
}

/// Apply advisory metadata. Never sets setuid/setgid/sticky, never makes a
/// file group/world-writable.
pub fn apply_metadata(path: &Path, mode: Option<u32>, mtime: Option<i64>) {
    #[cfg(all(test, target_os = "linux"))]
    disk::waits();
    if cfg!(target_os = "wasi") {
        // A browser has only its own times, and no rights.
        return;
    }
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        let m = (m & 0o755) | 0o600;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(m));
    }
    #[cfg(not(unix))]
    let _ = mode;
    // Not every system knows a time that far away.
    let since = mtime.and_then(|t| u64::try_from(t).ok());
    let time = since.and_then(|t| UNIX_EPOCH.checked_add(Duration::from_secs(t)));
    if let Some((time, f)) = time.zip(File::options().write(true).open(path).ok()) {
        let _ = f.set_modified(time);
    }
}

/// Make a rename or create in `dir` durable, if the system can do that.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    use io::ErrorKind::*;
    // Some systems say that a folder isn't something to be synced.
    const BAD: Option<i32> = Some(9);
    if !cfg!(unix) {
        return Ok(());
    }
    let done = File::open(dir).and_then(|dir| dir.sync_all());
    match done.as_ref().map_err(|e| e.kind()) {
        // One that's gone, or that nobody can write to, or we can't: then it isn't one we made.
        Err(NotFound | PermissionDenied | ReadOnlyFilesystem) => Ok(()),
        Err(InvalidInput | Unsupported) => Ok(()),
        Err(_) if done.as_ref().is_err_and(|e| e.raw_os_error() == BAD) => Ok(()),
        _ => done,
    }
}

/// The same for all folders this one is in.
pub fn sync_dirs(dir: &Path) -> io::Result<()> {
    dir.ancestors().try_for_each(sync_dir)
}

/// Make all files in `dir` durable, and where they are.
pub fn sync_all_in(dir: &Path) -> io::Result<()> {
    let mut dirs = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    let mut n = 0;
    while n < dirs.len() {
        for entry in std::fs::read_dir(&dirs[n])? {
            let entry = entry?;
            match entry.file_type()? {
                t if t.is_dir() => dirs.push(entry.path()),
                t if t.is_file() => files.push(entry.path()),
                _ => {}
            }
        }
        n += 1;
    }
    let sync = |at: &PathBuf| match File::options().write(true).open(at) {
        Ok(file) => file.sync_all(),
        // One that can't be written to.
        Err(_) => Ok(()),
    };
    at_once(&files, sync)
        .into_iter()
        .collect::<io::Result<()>>()?;
    at_once(&dirs, |dir| sync_dir(dir)).into_iter().collect()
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

    /// Copies to one disk wait for each other, but not to different ones, nor any
    /// longer once they're no longer wanted.
    #[test]
    fn each_disk_has_its_own_turn() {
        let going = || false;
        let one = Turn::on(Some(1), &going).unwrap();
        drop(Turn::on(Some(2), &going).unwrap());
        assert!(Turn::on(Some(1), &|| true).is_err());
        std::thread::scope(|s| {
            let next = s.spawn(|| Turn::on(Some(1), &going).unwrap());
            std::thread::sleep(Duration::from_millis(20));
            assert!(!next.is_finished());
            drop(one);
            drop(next.join().unwrap());
        });
    }

    /// What someone puts there while it's copied stays, and nothing is lost.
    #[cfg(target_os = "linux")]
    #[test]
    fn moves_to_another_disk() {
        use std::os::unix::fs::MetadataExt;
        let here = tempfile::tempdir().unwrap();
        let there = tempfile::tempdir_in("/dev/shm").unwrap();
        let on = |dir: &Path| std::fs::metadata(dir).unwrap().dev();
        if on(here.path()) == on(there.path()) {
            return;
        }
        let (from, to) = (here.path().join("0.part"), there.path().join("a.txt"));
        std::fs::write(&from, "new").unwrap();
        std::fs::write(&to, "old").unwrap();
        let taken = rename(&from, &to, &|| false).unwrap_err();
        assert_eq!(taken.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&to).unwrap(), b"old");
        assert_eq!(std::fs::read(&from).unwrap(), b"new");
        let at = place(&from, &to).unwrap();
        assert_eq!(at, there.path().join("a (1).txt"));
        assert_eq!(std::fs::read(&at).unwrap(), b"new");
        assert!(!from.exists());
        assert_eq!(std::fs::read_dir(there.path()).unwrap().count(), 2);
    }

    /// Whoever comes first has the name, and nobody takes it from them.
    #[test]
    fn a_name_is_only_given_once() {
        let tmp = tempfile::tempdir().unwrap();
        for n in 0..300 {
            let to = tmp.path().join(n.to_string());
            let all = std::sync::Barrier::new(4);
            let have = &|who: i32| {
                let from = to.with_extension(who.to_string());
                std::fs::write(&from, "new").unwrap();
                all.wait();
                link_only(&from, &to).is_ok() && !from.exists()
            };
            std::thread::scope(|s| {
                let all = [0, 1, 2, 3].map(|who| s.spawn(move || have(who)));
                let have = all.map(|one| one.join().unwrap());
                assert_eq!(have.iter().filter(|has| **has).count(), 1);
            });
        }
    }

    /// Not even a file whose name is that of the one that moves, with its folder's before it.
    #[cfg(target_os = "linux")]
    #[test]
    fn nothing_is_written_over_on_the_way() {
        let here = tempfile::tempdir().unwrap();
        let there = tempfile::tempdir_in("/dev/shm").unwrap();
        let from = here.path().join("trip/1.jpg");
        std::fs::create_dir(here.path().join("trip")).unwrap();
        std::fs::write(&from, "new").unwrap();
        let old = there.path().join("trip1.jpg");
        std::fs::write(&old, "old").unwrap();
        place(&from, &there.path().join("1.jpg")).unwrap();
        assert_eq!(std::fs::read(&old).unwrap(), b"old");
    }

    /// However many put files of the same name in the same place at once, all
    /// of them are there afterwards, next to what was there before.
    #[test]
    fn what_was_received_stays() {
        let tmp = tempfile::tempdir().unwrap();
        let (from, to) = (tmp.path().join("from"), tmp.path().join("to"));
        std::fs::create_dir_all(&from).unwrap();
        std::fs::create_dir_all(&to).unwrap();
        // The last has no room for a number, and its dot starts no extension.
        let longest = format!("{}.txt", "\u{e7}".repeat(125) + "x");
        let names = [
            "a.txt",
            ".hidden",
            "none",
            &longest,
            &format!("a.{}", "b".repeat(253)),
        ];
        assert_eq!((longest.len(), names[4].len()), (255, 255));
        #[cfg(unix)]
        std::os::unix::fs::symlink("nowhere", to.join("a.txt")).unwrap();
        std::thread::scope(|s| {
            for who in 0..8 {
                let (from, to) = (&from, &to);
                s.spawn(move || {
                    for (i, name) in names.iter().enumerate() {
                        let (mine, text) =
                            (from.join(format!("{who}-{i}")), format!("{who} {name}"));
                        std::fs::write(&mine, &text).unwrap();
                        let at = place(&mine, &to.join(name)).unwrap();
                        assert_eq!(std::fs::read_to_string(&at).unwrap(), text);
                    }
                });
            }
        });
        let all = std::fs::read_dir(&to).unwrap().map(|f| f.unwrap().path());
        let mut texts: Vec<_> = all.flat_map(std::fs::read_to_string).collect();
        texts.sort();
        texts.dedup();
        assert_eq!(texts.len(), 8 * names.len());
        #[cfg(unix)]
        assert!(to.join("a.txt").is_symlink());
    }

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

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::crash::{self, disk, files, how, on_disk, Its, Name, OTHER, TORN};

    const ROOT: usize = 0;
    const HERE: usize = 1;
    const THERE: usize = 2;
    const FROM: usize = 3;
    const TO: usize = 4;
    const NEAR: usize = 5;
    const NEW: u8 = 9;

    /// A file that's all there for good, and any other place, on the same disk or another one.
    fn any() {
        let d = disk();
        how().called = &[
            ("/", 9),
            ("/a", ROOT),
            ("/bb", ROOT),
            ("/a/0", HERE),
            ("/bb/to", THERE),
            ("/bb/.near", THERE),
        ];
        how().text = ".near";
        for n in [ROOT, HERE, THERE, FROM] {
            d.names[n] = Name {
                now: Some(n),
                kept: Some(n),
            };
            files()[n] = Its {
                has: NEW,
                synced: true,
                len: 0,
                tells: false,
                ours: true,
            };
        }
        // Nobody knows yet whether the new folder stays.
        d.names[THERE].kept = kani::any::<bool>().then_some(THERE);
        // What's there is someone else's, but for what was cut short the last time.
        for n in [TO, NEAR] {
            let there = kani::any::<bool>().then_some(n);
            d.names[n] = Name {
                now: there,
                kept: there,
            };
            files()[n] = Its {
                has: OTHER,
                synced: true,
                len: 0,
                tells: false,
                ours: n == NEAR,
            };
        }
        files()[NEAR].has = TORN;
        how().theirs = kani::any::<bool>().then_some(TO);
    }

    on_disk! {
        /// It's all there for good when it's copied, and nothing else has changed.
        #[kani::unwind(7)]
        fn it_is_copied_whole() {
            any();
            let d = disk();
            let was = d.names;
            let went = copy(Path::new("/a/0"), Path::new("/bb/.near"), &|| kani::any());
            let done = went.is_ok();
            assert!(went.as_ref().map_or_else(|e| e.kind(), |()| io::ErrorKind::Other) != io::ErrorKind::AlreadyExists);
            std::mem::forget(went);
            let near = d.names[NEAR].now.map(|n| files()[n]);
            assert!(!done || near.is_some_and(|its| its.has == NEW && its.synced && its.ours));
            assert!(d.names[..TO] == was[..TO] && (d.names[TO] == was[TO] || how().theirs.is_none()));
            assert!(files()[FROM].has == NEW && files()[FROM].synced && !d.harmed);
            kani::cover!(done && was[NEAR].now.is_none(), "it's made");
            kani::cover!(done && was[NEAR].now.is_some(), "it's written over");
            kani::cover!(!done && !d.stopped && near.is_some(), "it's only a part");
        }
    }

    /// In place of [`copy`]: what's proven of it.
    fn copies(_: &Path, to: &Path, _: &dyn Fn() -> bool) -> io::Result<()> {
        crash::asks()?;
        let d = disk();
        let near = d.name(to);
        let n = d.names[near].now.unwrap_or_else(|| d.new_file(near));
        let done: bool = kani::any();
        files()[n].synced = done || kani::any();
        files()[n].has = if done || kani::any() { NEW } else { TORN };
        match done {
            true => Ok(()),
            false => crash::asks().and(Err(io::ErrorKind::Interrupted.into())),
        }
    }

    /// Whenever it stops: it's in one of the two places, and never a part of it in the last one. What
    /// someone else has there stays.
    fn it_is_always_somewhere(across: bool, plain: bool, links: bool) {
        any();
        let d = disk();
        (how().across, how().plain, how().links) = (across, plain, links);
        if plain && !links {
            // It's only looked for a moment before.
            how().theirs = None;
        }
        let to = Spot(PathBuf::from("/bb/to"));
        let went = to.fill(Path::new("/a/0"), &|| kani::any());
        let done = matches!(went, Ok(Some(_)));
        kani::cover!(done, "it's there");
        kani::cover!(
            matches!(went, Ok(None)) && how().theirs.is_none(),
            "it's taken"
        );
        kani::cover!(went.is_err() && !d.stopped, "it can't be moved");
        std::mem::forget(went);
        std::mem::forget(to);
        assert!(crash::is_somewhere(FROM, TO, NEW, done));
    }

    macro_rules! always {
        ($name:ident, $across:expr, $plain:expr, $links:expr) => {
            on_disk! {
                #[kani::unwind(7)]
                #[kani::stub(copy, copies)]
                fn $name() {
                    it_is_always_somewhere($across, $plain, $links);
                }
            }
        };
    }
    always!(it_is_always_somewhere_on_one_disk, false, false, true);
    always!(it_is_always_somewhere_on_one_plain_disk, false, true, true);
    always!(
        it_is_always_somewhere_on_the_plainest_disk,
        false,
        true,
        false
    );
    always!(it_is_always_somewhere_between_disks, true, false, true);
    always!(it_is_always_somewhere_between_plain_disks, true, true, true);

    /// One name with a number for each time it's not free here, and one in capitals.
    const NAMES: [&str; 6] = [
        "/bb/to", "/bb/to1", "/bb/to2", "/bb/to3", "/bb/to4", "/bb/TO",
    ];
    const CAPITALS: usize = 5;

    /// In place of [`nth`]: all that matters is that they're different ones.
    fn numbered(_: &Path, n: u64) -> PathBuf {
        NAMES[n as usize].into()
    }

    /// In place of [`Spot::key`]: the same for two that only differ in capitals.
    fn key(at: &Path) -> String {
        match at.as_os_str().as_encoded_bytes().last() {
            Some(b'1') => "1",
            Some(b'2') => "2",
            Some(b'3') => "3",
            Some(b'4') => "4",
            _ => "to",
        }
        .into()
    }

    /// What the disk says each time it's asked: something is there, or not.
    static mut SAYS: usize = 0;

    fn says(_: &Path) -> bool {
        unsafe {
            let is = SAYS & 1 == 1;
            SAYS >>= 1;
            is
        }
    }

    /// Whoever else has a name: nobody gets it a second time, and not one that differs only in
    /// capitals either. The `other` has this one.
    fn nobody_else_has_it(other: Option<usize>) {
        let which: usize = kani::any();
        // One after the other, as each of them is quick when it's known.
        for n in 0..8 {
            if which == n {
                nobody_else_has(other, n & 1 == 1, n >> 1);
                kani::assume(false);
            }
        }
    }

    /// Nor the second one, if someone has that.
    fn nobody_else_has(first: Option<usize>, second: bool, says: usize) {
        unsafe { SAYS = says };
        let held = |name: usize| (key(Path::new(NAMES[name])), NAMES[name].into());
        let others = [first.map(held), second.then(|| held(1)), None];
        let count = usize::from(first.is_some()) + usize::from(second);
        *Spot::given() = BTreeMap::of(others);
        let one = Spot::at(Path::new(NAMES[0]));
        if let Some(one) = &one {
            let is = |name: usize| one.0.as_os_str() == NAMES[name];
            assert!(!(is(0) && first.is_some()) && !(is(1) && second));
            assert!(Spot::given().len() == count + 1);
            kani::cover!(is(2) && second, "another one");
        } else {
            assert!(first == Some(CAPITALS));
        }
        kani::cover!(
            one.is_none() || first != Some(CAPITALS),
            "it may be the same one"
        );
        drop(one);
        assert!(Spot::given().len() == count);
    }

    macro_rules! nobody {
        ($name:ident, $other:expr) => {
            #[kani::proof]
            #[kani::unwind(9)]
            #[kani::stub(nth, numbered)]
            #[kani::stub(Spot::key, key)]
            #[kani::stub(taken, says)]
            fn $name() {
                nobody_else_has_it($other);
            }
        };
    }
    nobody!(nobody_else_has_the_second_name, None);
    nobody!(nobody_else_has_that_name, Some(0));
    nobody!(nobody_else_has_it_in_capitals, Some(CAPITALS));
}
