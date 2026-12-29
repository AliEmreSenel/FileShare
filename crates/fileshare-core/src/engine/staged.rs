//! Received files on their way to their place. A chunk is *here* once it's
//! written, but *safe* only once the disk said so. Until then it's gone with a
//! power cut, or a drive that's pulled out. And a disk that couldn't write it
//! after all says so only once.

use super::{
    activity::{meter, Io},
    fsio,
    get::Moving,
    volume::{self, Volume},
};
use crate::{
    drives::Drives,
    manifest::{self, Hash},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, RwLock, Weak,
    },
};

/// A piece, and where it is in its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Span {
    pub at: u64,
    pub len: u32,
    pub hash: Hash,
}

impl Span {
    /// Whether it's in this file, as far as that can be read.
    pub fn is_in(&self, file: &File, buf: &mut Vec<u8>) -> io::Result<bool> {
        buf.resize(self.len as usize, 0);
        let read = fsio::read_at(file, buf, self.at);
        meter().add(Io::DiskRead, buf.len());
        match read {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            read => read.map(|()| manifest::chunk_hash(buf) == self.hash),
        }
    }
}

/// What those who write a transfer's files have to know of it.
#[derive(Default)]
pub struct Staging {
    /// It's over, and all that was here of it is deleted.
    pub over: AtomicBool,
    /// Its folder has been made. If that isn't there, neither is what was in
    /// it: it's not to be made again before that's settled.
    pub made: AtomicBool,
    /// The same for the one that's in.
    pub there: AtomicBool,
    pub drives: Arc<Drives>,
    /// What its files are on, while one of them needs that.
    pub volume: Mutex<Weak<Volume>>,
    /// The last [`Pieces::turn`](super::pieces::Pieces) that something was written in.
    turn: RwLock<u64>,
}

impl Staging {
    pub fn on(drives: &Arc<Drives>) -> Arc<Self> {
        Arc::new(Self {
            drives: drives.clone(),
            ..Self::default()
        })
    }

    /// Write something. If it's the first of its turn, that's once all that's older is written, and
    /// what's older doesn't begin any more: it could end up on top of this.
    fn in_turn(&self, turn: u64, write: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut now = self.turn.read().unwrap_or_else(|e| e.into_inner());
        if *now < turn {
            drop(now);
            let mut last = self.turn.write().unwrap_or_else(|e| e.into_inner());
            *last = turn.max(*last);
            drop(last);
            now = self.turn.read().unwrap_or_else(|e| e.into_inner());
        }
        match *now == turn {
            true => write(),
            false => Err(io::ErrorKind::Interrupted.into()),
        }
    }

    fn volume(&self, dir: &Path) -> Option<Arc<Volume>> {
        let mut last = self.volume.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(volume) = last.upgrade().filter(|v| v.works()) {
            return Some(volume);
        }
        let new = Arc::new(Volume::of(dir)?);
        *last = Arc::downgrade(&new);
        Some(new)
    }
}

/// What there is of a transfer on the disk it's received on.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// Whether its folder is there, and the one that's in, on its drive.
    pub folder: bool,
    pub within: bool,
    /// Files that aren't in their place yet, and how long each is.
    pub parts: BTreeMap<u64, u64>,
    /// Those that were on their way and are where they belong.
    pub placed: BTreeSet<u64>,
}

/// What a file is called until it has its place.
pub fn part_name(file: u64) -> String {
    format!("{file}.part")
}

impl Found {
    pub fn at(drives: &Drives, staging: &Path, moving: &Moving) -> Self {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        let within = staging.parent().is_some_and(|dir| dir.exists());
        let within = within && drives.away(staging).is_none();
        let all = std::fs::read_dir(staging).and_then(|all| {
            // Nothing if only some of them can be seen.
            all.map(|e| Ok(e?.file_name()))
                .collect::<io::Result<Vec<_>>>()
        });
        let part = |name: &std::ffi::OsString| {
            let file = name.to_str()?.strip_suffix(".part")?.parse().ok()?;
            Some((file, std::fs::metadata(staging.join(name)).ok()?.len()))
        };
        let parts: BTreeMap<u64, u64> = all.iter().flatten().filter_map(part).collect();
        let gone = moving.iter().filter(|(f, _)| !parts.contains_key(f));
        let placed = gone.filter(|(_, at)| at.0.exists()).map(|(f, _)| *f);
        Self {
            folder: all.is_ok(),
            within: within || all.is_ok(),
            placed: placed.collect(),
            parts,
        }
    }
}

/// A file that's being received. Who needs it first opens it.
pub struct Staged {
    at: PathBuf,
    /// Some of what's in it counts as here.
    old: bool,
    staging: Arc<Staging>,
    file: OnceLock<File>,
    volume: OnceLock<Option<Arc<Volume>>>,
}

impl Staged {
    pub fn new(at: PathBuf, old: bool, staging: Arc<Staging>) -> Self {
        Self {
            at,
            old,
            staging,
            file: OnceLock::new(),
            volume: OnceLock::new(),
        }
    }

    /// What it's on. If some of what was written to this one is lost, that says
    /// so, also when this one is closed.
    pub fn volume(&self) -> Option<Arc<Volume>> {
        self.volume.get()?.clone()
    }

    fn open(&self) -> io::Result<&File> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::answers(&self.at);
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        if let Some(file) = self.file.get() {
            return Ok(file);
        }
        let file = self.opened()?;
        let dir = self.at.parent().unwrap_or(&self.at);
        // Before anything is written to it.
        self.volume.get_or_init(|| self.staging.volume(dir));
        Ok(self.file.get_or_init(|| file))
    }

    /// Do `what` with it. If it isn't open, it isn't afterwards: there may be too
    /// many.
    fn once<R>(&self, what: impl FnOnce(&File) -> io::Result<R>) -> io::Result<R> {
        if self.file.get().is_some() {
            return what(self.open()?);
        }
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        what(&self.opened()?)
    }

    fn opened(&self) -> io::Result<File> {
        let dir = self.at.parent().unwrap_or(&self.at);
        let made = || {
            self.staging.made.load(Ordering::SeqCst)
                || self.staging.there.load(Ordering::SeqCst)
                    && dir.parent().is_some_and(|within| !within.exists())
                || self.staging.drives.away(dir).is_some()
        };
        let mut how = File::options();
        how.read(true).write(true).create(!self.old);
        let file = how.open(&self.at).or_else(|e| {
            if e.kind() != io::ErrorKind::NotFound || self.old {
                return Err(e);
            }
            // Or someone else has made it since: then it's there now.
            if !made() {
                std::fs::create_dir_all(dir)?;
            }
            how.open(&self.at)
        })?;
        self.staging.made.store(true, Ordering::SeqCst);
        if self.staging.over.load(Ordering::SeqCst) {
            // It may have been deleted before this.
            let _ = std::fs::remove_file(&self.at);
            let _ = std::fs::remove_dir(dir);
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(file)
    }

    pub fn write(&self, data: &[u8], at: u64, turn: u64) -> io::Result<()> {
        let write = || fsio::write_at(self.open()?, data, at).map_err(|e| self.why(e));
        self.staging.in_turn(turn, write)?;
        self.volume().iter().for_each(|v| v.wrote(data.len()));
        meter().add(Io::DiskWrite, data.len());
        Ok(())
    }

    /// Whatever it's called: if its folder isn't there any more, that's why.
    fn why(&self, e: io::Error) -> io::Error {
        let there = self.at.parent().is_some_and(|dir| dir.exists());
        match there || !self.staging.made.load(Ordering::SeqCst) {
            true => e,
            false => io::ErrorKind::NotFound.into(),
        }
    }

    /// Have the volume it's on start with what was written to it.
    fn hand_over(&self, file: &File, volume: &Volume) -> io::Result<()> {
        volume.takes(file)
    }

    fn sync(&self, file: &File) -> io::Result<()> {
        file.sync_data()
    }
}

/// What's here of a file, to be made safe.
pub struct Unsafe {
    pub file: u64,
    /// What it was written to, or something new if that was closed.
    pub to: Arc<Staged>,
    pub pieces: Vec<Span>,
    /// Some were written to it before it was closed and opened again, or the disk
    /// has already said that something's wrong. If it failed them it may never say
    /// so: they have to be read.
    pub again: AtomicBool,
    /// This says so, whichever of them it was.
    pub volume: Option<Arc<Volume>>,
    /// All of it is here, and this is how long it is.
    pub whole: Option<u64>,
    /// How often some of it was lost before.
    pub lost: u32,
}

/// What became of that.
pub struct Kept {
    pub file: u64,
    pub to: Arc<Staged>,
    pub count: usize,
    pub lost: u32,
    /// All of them are safe but these. If the file isn't there, or some of it,
    /// that's an error of that name.
    pub how: io::Result<Vec<u64>>,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Self {
            file, count, how, ..
        } = self;
        let to = Arc::as_ptr(&self.to);
        write!(f, "{count} of {file} {how:?} {} {to:?}", self.lost)
    }
}

impl Unsafe {
    fn is_nothing(&self) -> bool {
        self.pieces.is_empty() && self.whole.is_none()
    }

    /// If all of it should be here: whether it is, and nothing else.
    fn look(&self, file: &File) -> io::Result<()> {
        // It's moved by its name, and another disk may be there by now.
        #[cfg(unix)]
        if self.whole.is_some() {
            use std::os::unix::fs::MetadataExt;
            let id = |m: std::fs::Metadata| (m.dev(), m.ino());
            if id(file.metadata()?) != id(std::fs::metadata(&self.to.at)?) {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        if let Some(size) = self.whole {
            let there = file.metadata()?.len();
            if there < size {
                return Err(io::ErrorKind::NotFound.into());
            }
            // What was there before was longer.
            if there > size {
                file.set_len(size)?;
            }
        }
        Ok(())
    }

    /// Those that are lost. The others are safe now, if they weren't `already`.
    fn secure(&self, already: bool) -> io::Result<Vec<u64>> {
        #[cfg(all(test, target_os = "linux"))]
        super::disk::waits();
        if self.is_nothing() {
            return Ok(Vec::new());
        }
        self.to.once(|file| {
            self.look(file)?;
            let mut bad = Vec::new();
            if already {
                return Ok(bad);
            }
            self.to.sync(file)?;
            if self.again.load(Ordering::SeqCst) {
                let mut buf = Vec::new();
                // If it can't be read now it's not here either.
                let is_in = |c: &Span, buf: &mut _| c.is_in(file, buf).unwrap_or(false);
                let gone = self.pieces.iter().filter(|c| !is_in(c, &mut buf));
                bad.extend(gone.map(|c| c.at));
            }
            Ok(bad)
        })
    }
}

/// Ask for all of these at once. If something was lost, or that's not known, it
/// has to be asked for each.
fn are_safe(all: &[&Unsafe]) -> bool {
    let Some(volume) = &all[0].volume else {
        return false;
    };
    let there = fsio::at_once(all, |of| {
        let takes = |file: &File| of.look(file).and_then(|()| of.to.hand_over(file, volume));
        let takes = of.is_nothing() || of.to.once(takes).is_ok();
        of.again.fetch_or(!takes, Ordering::SeqCst);
        takes
    });
    // Some file systems don't have the disk itself write what it holds back: that's
    // only done for a file.
    let last = |of: &&Unsafe| of.to.once(|file| of.to.sync(file)).is_ok();
    there.into_iter().all(|there| there)
        && volume.sync()
        && all.iter().find(|of| !of.is_nothing()).is_none_or(last)
}

/// Make these safe, all at once.
pub fn keep(all: Vec<Unsafe>) -> Vec<Kept> {
    let volume = all.iter().find_map(|of| of.volume.clone());
    let is_on = |of: &Unsafe| {
        let both = of.volume.as_ref().zip(volume.as_ref());
        both.is_some_and(|(a, b)| Arc::ptr_eq(a, b))
    };
    let on_it: Vec<&Unsafe> = all.iter().filter(|of| is_on(of)).collect();
    let safe = on_it.len() >= volume::MANY
        && volume.as_ref().is_some_and(|v| v.works() && v.is_quick())
        && are_safe(&on_it);
    let how = fsio::at_once(&all, |of| {
        let how = of.secure(safe && is_on(of));
        how.map_err(|e| of.to.why(e))
    });
    // They're only there if their folder says so as well. What's made here is all on one file system,
    // and if that was asked, so was the folder.
    let dir = all.first().and_then(|of| of.to.at.parent());
    let named = match safe && on_it.len() == all.len() {
        true => Ok(()),
        false => dir.map_or(Ok(()), fsio::sync_dirs),
    };
    for of in &all {
        let bytes = of.pieces.iter().map(|c| i64::from(c.len)).sum();
        of.volume.iter().for_each(|v| v.safe(bytes));
    }
    let kept = |(of, how): (Unsafe, io::Result<_>)| Kept {
        file: of.file,
        count: of.pieces.len(),
        to: of.to,
        lost: of.lost,
        how: match &named {
            Err(e) if how.is_ok() => Err(e.kind().into()),
            _ => how,
        },
    };
    all.into_iter().zip(how).map(kept).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    /// Each file has a name of its own, by which it's found again.
    #[test]
    fn it_is_found_by_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let ends = (0..=19).map(|n| 10u64.pow(n));
        let all = BTreeSet::from_iter(ends.flat_map(|n| [n - 1, n]).chain([u64::MAX]));
        for file in &all {
            std::fs::write(dir.path().join(part_name(*file)), "").unwrap();
        }
        let found = Found::at(&Drives::default(), dir.path(), &Moving::new());
        assert!(found.parts.into_keys().eq(all));
    }

    /// Someone is still at something that isn't wanted any more when it comes anew: that's written after
    /// it, and what hadn't begun by then isn't written at all.
    #[test]
    fn nothing_older_ends_up_on_top() {
        let (staging, said) = (Staging::default(), Mutex::new(Vec::new()));
        let (began, goes_on) = (Barrier::new(2), Barrier::new(2));
        let says = |what| {
            said.lock().unwrap().push(what);
            Ok(())
        };
        std::thread::scope(|s| {
            s.spawn(|| {
                let slow = || {
                    began.wait();
                    goes_on.wait();
                    says("older")
                };
                staging.in_turn(1, slow).unwrap();
            });
            began.wait();
            // Others of the same turn don't wait for it.
            staging.in_turn(1, || says("same")).unwrap();
            let newer = s.spawn(|| staging.in_turn(2, || says("newer")));
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(!newer.is_finished());
            goes_on.wait();
        });
        let late = staging.in_turn(1, || says("late")).unwrap_err();
        assert_eq!(late.kind(), io::ErrorKind::Interrupted);
        assert_eq!(*said.lock().unwrap(), ["same", "older", "newer"]);
    }

    /// Its folder is made by who comes first, whoever else looks for it just then.
    #[test]
    fn all_can_begin_at_once() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..300 {
            let (all, staging) = (Barrier::new(4), Arc::new(Staging::default()));
            let at = dir.path().join(n.to_string());
            std::thread::scope(|s| {
                for file in 0..4 {
                    let one = Staged::new(at.join(part_name(file)), false, staging.clone());
                    let all = &all;
                    s.spawn(move || {
                        all.wait();
                        one.write(b"some", 0, 0).unwrap();
                    });
                }
            });
            // Once it was there it isn't made again.
            std::fs::remove_dir_all(&at).unwrap();
            let late = Staged::new(at.join(part_name(4)), false, staging);
            let gone = late.write(b"some", 0, 0).unwrap_err();
            assert_eq!(gone.kind(), io::ErrorKind::NotFound);
            assert!(!at.exists());
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::activity::ActivityMeter;
    use crate::engine::crash::{self, disk, files, how, on_disk, Its, Name, TORN};
    use crate::engine::whole::anything;

    const ROOT: usize = 0;
    const WITHIN: usize = 1;
    const DIR: usize = 2;
    const ONE: usize = 3;
    const TWO: usize = 4;
    const NEW: u8 = 9;
    const NAMES: [&str; 2] = ["/d/.x/0", "/d/.x/10"];

    /// A folder with up to two files that aren't done, in one that may be gone as well.
    fn any() {
        let d = disk();
        how().called = &[
            ("/", 9),
            ("/d", ROOT),
            ("/d/.x", WITHIN),
            (NAMES[0], DIR),
            (NAMES[1], DIR),
        ];
        let mut there = true;
        for n in 0..5 {
            // Nothing is there without its folder.
            let is = there && (n == ROOT || kani::any());
            there = if n < ONE { is } else { there };
            d.names[n] = Name {
                now: is.then_some(n),
                kept: (is && (n == ROOT || kani::any())).then_some(n),
            };
            files()[n] = Its {
                has: kani::any(),
                synced: kani::any(),
                len: kani::any(),
                tells: kani::any(),
                ours: n >= DIR,
            };
        }
    }

    /// Someone has it until the end.
    fn stays<T>(it: Arc<T>) -> Arc<T> {
        std::mem::forget(it.clone());
        it
    }

    fn staging() -> Arc<Staging> {
        let it = Staging::default();
        it.made.store(kani::any(), Ordering::SeqCst);
        it.there.store(kani::any(), Ordering::SeqCst);
        it.over.store(kani::any(), Ordering::SeqCst);
        *it.turn.write().unwrap() = kani::any();
        stays(Arc::new(it))
    }

    fn away(_: &Drives, _: &Path) -> Option<PathBuf> {
        kani::any::<bool>().then(PathBuf::new)
    }

    fn no_volume(_: &Staging, _: &Path) -> Option<Arc<Volume>> {
        None
    }

    fn nobody_counts() -> &'static ActivityMeter {
        Box::leak(Box::new(anything()))
    }

    fn adds(_: &ActivityMeter, _: Io, _: usize) {}

    on_disk! {
        /// What's written goes to the file with that name, to where it was meant to go, and
        /// nowhere else. Its folder is only made if it wasn't there before, and what's over isn't
        /// begun again. Once something newer was written, nothing older is.
        #[kani::unwind(6)]
        #[kani::stub(Drives::away, away)]
        #[kani::stub(Staging::volume, no_volume)]
        #[kani::stub(crate::engine::activity::meter, nobody_counts)]
        #[kani::stub(ActivityMeter::add, adds)]
        fn it_is_written_where_it_belongs() {
            any();
            let d = disk();
            let was = d.names;
            let staging = staging();
            let begun = staging.made.load(Ordering::SeqCst);
            let over = staging.over.load(Ordering::SeqCst);
            let (last, turn) = (*staging.turn.read().unwrap(), kani::any());
            let old = kani::any();
            let it = Staged::new(NAMES[0].into(), old, staging);
            let at = kani::any();
            let wrote = it.write(&[NEW], at, turn);
            assert!(*it.staging.turn.read().unwrap() == last.max(turn));
            assert!(d.wrote.is_none() || turn >= last);
            let its = d.names[ONE].now;
            if wrote.is_ok() {
                assert!(d.wrote == Some((its.unwrap(), at, NEW)) && !over);
                assert!(!old || its == was[ONE].now);
            }
            assert!(d.wrote.is_none() || its.is_some_and(|n| d.wrote.unwrap().0 == n));
            assert!(d.names[TWO] == was[TWO]);
            assert!(!begun || was[DIR].now.is_some() || d.names[DIR].now.is_none());
            assert!(!d.harmed && d.names[WITHIN].now.or(was[WITHIN].now) == d.names[WITHIN].now);
            kani::cover!(wrote.is_ok() && was[DIR].now.is_none(), "its folder is made");
            kani::cover!(wrote.is_ok() && old, "it was there");
            kani::cover!(wrote.is_err() && begun && was[DIR].now.is_none(), "it's gone");
            kani::cover!(over && was[ONE].now.is_some() && its.is_none(), "it's over");
            std::mem::forget(it);
        }
    }
    /// In place of [`Staged::opened`]: the file with its name, that's only made if there's none.
    fn opens(it: &Staged) -> io::Result<File> {
        let d = disk();
        let name = d.name(&it.at);
        crash::asks()?;
        match d.names[name].now {
            Some(n) => Ok(crash::file(n)),
            None if it.old => Err(io::ErrorKind::NotFound.into()),
            None => Ok(crash::file(d.new_file(name))),
        }
    }

    /// It's only asked for here if it is.
    fn is_open(it: &Staged) -> io::Result<&File> {
        Ok(it.file.get().unwrap())
    }

    on_disk! {
        /// That's all it does with a file.
        #[kani::unwind(6)]
        #[kani::stub(Drives::away, away)]
        fn it_opens_its_own_file() {
            any();
            let d = disk();
            let was = d.names;
            let it = Staged::new(NAMES[0].into(), kani::any(), staging());
            let file = it.opened();
            if let Ok(file) = &file {
                assert!(d.names[ONE].now == Some(crash::of(file)) && !d.stopped);
                assert!(was[ONE].now.is_none() || was[ONE] == d.names[ONE]);
                assert!(was[ONE].now.is_some() || !it.old);
                assert!(was[TWO] == d.names[TWO]);
                kani::cover!(was[ONE].now.is_some(), "it's there");
                kani::cover!(was[ONE].now.is_none(), "it's made");
            }
            std::mem::forget((it, file));
        }
    }

    fn is_in(of: &Span, file: &File, _: &mut Vec<u8>) -> io::Result<bool> {
        let n = crash::of(file);
        assert!(of.at == n as u64);
        // If it can't be read, that's the same as if it's not there.
        Ok(files()[n].has == NEW && crash::asks().is_ok())
    }

    fn one_by_one<T: Sync, R: Send>(_: usize, all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
        all.iter().map(it).collect()
    }

    fn syncs(_: &Volume) -> bool {
        crash::sync_everything()
    }

    fn takes(_: &Volume, _: &File) -> io::Result<()> {
        crash::asks()
    }

    fn safe(_: &Volume, _: i64) {}

    /// This one is to be made safe: some of it that was written, or all of it. If some of that is
    /// lost by now, the disk is yet to say so, or it may have said it to someone else.
    fn some(name: usize, volume: Option<&Arc<Volume>>, open: bool, some: bool) -> Unsafe {
        let d = disk();
        let its = &files()[name];
        let again: bool = kani::any();
        kani::assume(its.has == NEW || its.has == TORN && (its.tells || again));
        kani::assume(volume.is_none() || its.has == NEW || d.tells);
        // Nobody else deletes what isn't done.
        kani::assume(d.names[name].now.is_some() || !some && !open);
        let to = Staged::new(NAMES[name - ONE].into(), kani::any(), staging());
        if open {
            _ = to.file.set(crash::file(name));
        }
        let piece = Span {
            at: name as u64,
            len: 1,
            hash: [0; 32],
        };
        Unsafe {
            file: name as u64,
            to: stays(Arc::new(to)),
            pieces: if some { vec![piece] } else { Vec::new() },
            again: again.into(),
            volume: volume.cloned(),
            whole: kani::any::<bool>().then(|| kani::any()),
            lost: 0,
        }
    }

    /// In place of [`Unsafe::secure`]: what's proven of it.
    fn secures(it: &Unsafe, already: bool) -> io::Result<Vec<u64>> {
        crash::asks()?;
        let d = disk();
        let (name, some) = (it.file as usize, !it.pieces.is_empty());
        if already {
            return Ok(Vec::new());
        }
        let Some(n) = d.names[name].now else {
            kani::assume(!some && it.whole.is_none());
            return Ok(Vec::new());
        };
        files()[n].synced |= kani::any::<bool>();
        let lost = some && kani::any();
        kani::assume(is_secure(name, some && !lost, it.whole));
        Ok(lost.then_some(name as u64).into_iter().collect())
    }

    /// What's written to it doesn't get lost, and it's all of it if it has to be, and no more.
    fn is_secure(name: usize, some: bool, whole: Option<u64>) -> bool {
        let Some(n) = disk().names[name].now else {
            return !some && whole.is_none();
        };
        let its = &files()[n];
        (!some || its.has == NEW && its.synced) && whole.is_none_or(|size| its.len == size)
    }

    /// Nor asked for here, where nothing is on a volume that says so.
    fn are_not(_: &[&Unsafe]) -> bool {
        panic!()
    }

    macro_rules! keeps {
        ($(#[$about:meta])* fn $name:ident() $what:block) => {
            on_disk! {
                $(#[$about])*
                #[kani::unwind(6)]
                #[kani::stub(Staged::open, is_open)]
                #[kani::stub(Staged::opened, opens)]
                #[kani::stub(Staging::volume, no_volume)]
                #[kani::stub(Span::is_in, is_in)]
                #[kani::stub(fsio::in_threads, one_by_one)]
                #[kani::stub(Volume::sync, syncs)]
                #[kani::stub(Volume::takes, takes)]
                #[kani::stub(Volume::safe, safe)]
                fn $name() $what
            }
        };
    }

    /// One file: what isn't said to be lost is on the disk for good.
    fn what_is_secured_is_not_lost(open: bool, had: bool) {
        any();
        let one = some(ONE, None, open, had);
        let how = one.secure(false);
        if let Ok(bad) = &how {
            assert!(is_secure(ONE, had && bad.is_empty(), one.whole));
            assert!(bad.is_empty() || had);
            kani::cover!(one.whole.is_some(), "it's safe");
            kani::cover!(had == !bad.is_empty(), "it was lost, and nobody said so");
        } else {
            kani::cover!(!disk().stopped, "it can't be");
        }
        std::mem::forget((one, how));
    }

    keeps! {
        fn what_is_secured_is_not_lost_if_open() {
            what_is_secured_is_not_lost(true, true);
        }
    }

    keeps! {
        fn what_is_secured_is_not_lost_if_closed() {
            what_is_secured_is_not_lost(false, true);
        }
    }

    keeps! {
        fn what_is_secured_is_whole() {
            what_is_secured_is_not_lost(kani::any(), false);
        }
    }

    keeps! {
        /// It's there after the computer stopped, by its name as well.
        #[kani::stub(Unsafe::secure, secures)]
        #[kani::stub(are_safe, are_not)]
        fn what_is_kept_stays() {
            any();
            let had: bool = kani::any();
            let one = some(ONE, None, false, had);
            let whole = one.whole;
            let kept = keep(vec![one]);
            assert!(kept.len() == 1 && kept[0].file == ONE as u64);
            if let Ok(bad) = &kept[0].how {
                let there = had && bad.is_empty();
                assert!(is_secure(ONE, there, whole));
                assert!(!(there || whole.is_some()) || disk().after(ONE).is_some());
                kani::cover!(there && whole.is_some(), "it's safe");
                kani::cover!(!bad.is_empty(), "it's lost");
            } else {
                kani::cover!(!disk().stopped, "it can't be");
            }
            std::mem::forget(kept);
        }
    }

    keeps! {
        /// The same if the file system is asked for all of them at once.
        fn all_that_is_on_it_stays() {
            any();
            disk().tells = kani::any();
            let volume = Arc::new(anything::<Volume>());
            let all = [some(ONE, Some(&volume), true, true), some(TWO, Some(&volume), false, kani::any())];
            let safe = are_safe(&[&all[0], &all[1]]);
            for (one, name) in all.iter().zip([ONE, TWO]) {
                let had = !one.pieces.is_empty();
                assert!(!safe || is_secure(name, had, one.whole));
                let some = had || one.whole.is_some();
                assert!(!safe || !some || disk().after(name).is_some());
            }
            kani::cover!(safe && !all[1].pieces.is_empty(), "they're safe");
            kani::cover!(!safe && !disk().stopped, "they're not");
            std::mem::forget((all, volume));
        }
    }
}
