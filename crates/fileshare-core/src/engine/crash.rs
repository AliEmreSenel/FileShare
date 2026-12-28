//! A disk for proofs, in place of the system's calls. Each of them may fail, and the computer may
//! stop before each. Then of what was written only what was synced is there for sure, and a name
//! only if its folder was synced: all else may be there or not. Someone else may put something
//! where there's nothing yet, at any time.

use super::fsio::{Spot, Turn};
use rustix::{fs::RenameFlags, io::Errno, path::Arg};
use std::{
    alloc::Allocator,
    fs::{File, Metadata, OpenOptions},
    io,
    mem::MaybeUninit,
    os::fd::{AsFd, AsRawFd as _, FromRawFd as _, OwnedFd},
    path::Path,
    ptr::{addr_of, addr_of_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    vec::IntoIter,
};

/// So many names and files there are.
const ROOM: usize = 7;
/// What's there at first by each name, and what's made there.
const FILES: usize = 2 * ROOM;

/// What's in a file: something whole, or only a part of it.
pub const TORN: u8 = 0;
/// Or what someone else put there.
pub const OTHER: u8 = 1;

/// What a name leads to now, and what it would if the computer stopped.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Name {
    pub now: Option<usize>,
    pub kept: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Its {
    pub has: u8,
    pub synced: bool,
    pub len: u64,
    /// Some of it is lost, and whoever syncs it next hears that.
    pub tells: bool,
    /// Made by this program, under a name that's its own.
    pub ours: bool,
}

/// What's there. In parts, as what's never changed is much less to prove something with if it's not
/// next to what is.
pub struct Disk {
    pub names: [Name; ROOM],
    pub stopped: bool,
    /// Something of someone else's was replaced, deleted or written to.
    pub harmed: bool,
    /// Whoever syncs all there is next hears that some of it is lost.
    pub tells: bool,
    /// Which file was written to at last, where, and what.
    pub wrote: Option<(usize, u64, u8)>,
    /// So much was read of what was opened last, which may be made, and is empty then.
    read: usize,
    creates: bool,
    empties: bool,
}

/// How it is.
pub struct How {
    /// Each name, and the folder it's in.
    pub called: &'static [(&'static str, usize)],
    /// The one that's made up.
    pub text: &'static str,
    /// Names that differ only in capitals are the same.
    pub folds: bool,
    /// Each folder is on a disk of its own.
    pub across: bool,
    /// Whether it can rename only if nothing is there, and give a file two names.
    pub plain: bool,
    pub links: bool,
    /// Where someone else may put something.
    pub theirs: Option<usize>,
    /// What becomes true at some time.
    pub ends: Option<&'static AtomicBool>,
}

static mut DISK: Disk = Disk {
    names: [Name {
        now: None,
        kept: None,
    }; ROOM],
    stopped: false,
    harmed: false,
    tells: false,
    wrote: None,
    read: 0,
    creates: false,
    empties: false,
};

static mut HOW: How = How {
    called: &[],
    text: "",
    folds: false,
    across: false,
    plain: false,
    links: false,
    theirs: None,
    ends: None,
};

static mut ALL: [Its; FILES] = [Its {
    has: TORN,
    synced: false,
    len: 0,
    tells: false,
    ours: false,
}; FILES];

pub fn disk() -> &'static mut Disk {
    unsafe { &mut *addr_of_mut!(DISK) }
}

pub fn how() -> &'static mut How {
    unsafe { &mut *addr_of_mut!(HOW) }
}

pub fn files() -> &'static mut [Its; FILES] {
    unsafe { &mut *addr_of_mut!(ALL) }
}

impl Disk {
    /// Something is asked of it. Whether it does that.
    fn does(&mut self) -> bool {
        if let Some(name) = how().theirs.filter(|_| kani::any()) {
            if self.names[name].now.is_none() {
                let n = self.new_file(name);
                files()[n] = Its {
                    has: OTHER,
                    synced: true,
                    len: 0,
                    tells: false,
                    ours: false,
                };
                how().theirs = None;
            }
        }
        if let Some(ends) = how().ends.filter(|_| kani::any()) {
            ends.store(true, Ordering::SeqCst);
        }
        self.stopped |= kani::any::<bool>();
        !self.stopped && kani::any()
    }

    /// Which name that is: the length and the last letter say which of those there are.
    pub fn name(&self, path: &Path) -> usize {
        let path = path.as_os_str().as_encoded_bytes();
        for n in 0..how().called.len() {
            let its = how().called[n].0.as_bytes();
            if its.len() == path.len() && (how().folds || its.last() == path.last()) {
                return n;
            }
        }
        panic!("nothing is called that");
    }

    fn at(&self, path: &Path) -> Option<usize> {
        self.names[self.name(path)].now
    }

    /// It may be there for good by now, or not yet.
    fn leads(&mut self, name: usize, to: Option<usize>) {
        self.names[name].now = to;
        if kani::any() {
            self.names[name].kept = to;
        }
    }

    pub fn new_file(&mut self, name: usize) -> usize {
        let n = ROOM + name;
        assert!(!files()[n].ours, "each is made once here");
        files()[n] = Its {
            has: TORN,
            synced: false,
            len: 0,
            tells: false,
            ours: true,
        };
        self.leads(name, Some(n));
        n
    }

    fn changes(&mut self, n: usize) {
        self.harmed |= !files()[n].ours;
        (files()[n].has, files()[n].synced) = (TORN, false);
    }

    /// This name is given to something else, or to nothing.
    fn loses(&mut self, name: usize) {
        self.harmed |= self.names[name].now.is_some_and(|n| !files()[n].ours);
    }

    /// What's there now, if anything is.
    pub fn has(&self, name: usize) -> Option<u8> {
        self.names[name].now.map(|n| files()[n].has)
    }

    /// The same after the computer stopped: if a folder isn't there, nothing in it is.
    pub fn after(&self, name: usize) -> Option<u8> {
        let its = files()[self.names[name].kept?];
        let mut dir = how().called[name].1;
        while dir < ROOM {
            self.names[dir].kept?;
            dir = how().called[dir].1;
        }
        Some(if its.synced { its.has } else { TORN })
    }
}

/// If that can't be asked, it seems that nothing is there.
pub fn exists(path: &Path) -> bool {
    disk().does() && disk().at(path).is_some()
}

/// The same, but a disk that can't tell when it moves something is never asked in vain.
pub fn taken(path: &Path) -> bool {
    let answers = disk().does();
    kani::assume(answers || disk().stopped || !how().plain || how().links);
    answers && disk().at(path).is_some()
}

/// The folder it's in, as it's known here.
pub fn parent(path: &Path) -> Option<&Path> {
    let (dir, _) = how().called.get(how().called[disk().name(path)].1)?;
    Some(Path::new(dir))
}

/// There's only one who copies here.
pub fn turn(_: Option<u64>, _: &dyn Fn() -> bool) -> io::Result<Turn> {
    Ok(Turn(None))
}

pub fn is_over(_: &mut Turn) {}

pub fn which(_: &Path) -> Option<u64> {
    None
}

/// What a path is called has nothing to do with what comes of it.
pub fn hash(_: &[u8]) -> blake3::Hash {
    [0; 32].into()
}

fn fails<T>() -> io::Result<T> {
    Err(io::ErrorKind::Other.into())
}

fn is_not_there<T>() -> io::Result<T> {
    Err(io::ErrorKind::NotFound.into())
}

pub fn create_dir_all<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let d = disk();
    if !d.does() {
        return fails();
    }
    for dir in path.as_ref().ancestors() {
        let n = d.name(dir);
        if d.names[n].now.is_none() {
            d.new_file(n);
        }
    }
    Ok(())
}

/// In place of [`File::open`].
pub fn open<P: AsRef<Path>>(path: P) -> io::Result<File> {
    disk().read = 0;
    opened(path.as_ref(), false, false)
}

/// A file is read in two parts, as only the last one says what it is.
pub fn read<'a>(f: &mut &'a File, buf: &mut [u8]) -> io::Result<usize>
where
    'a: 'a,
{
    let d = disk();
    if !d.does() {
        return fails();
    }
    d.read += 1;
    match d.read {
        1 => buf[0] = TORN,
        2 => buf[0] = files()[of(f)].has,
        _ => return Ok(0),
    }
    Ok(1)
}

/// Some of it at a time: the real one asks the system in ways of its own.
pub fn copy<R: io::Read + ?Sized, W: io::Write + ?Sized>(r: &mut R, w: &mut W) -> io::Result<u64> {
    let mut buf = [0];
    let n = r.read(&mut buf)?;
    if n > 0 {
        w.write(&buf)?;
    }
    Ok(n as u64)
}

/// To write to it.
fn opened(path: &Path, creates: bool, empties: bool) -> io::Result<File> {
    let d = disk();
    if !d.does() {
        return fails();
    }
    let name = d.name(path);
    if let Some(n) = d.names[name].now {
        if empties {
            d.changes(n);
        }
        return Ok(file(n));
    }
    if !creates || d.names[how().called[name].1].now.is_none() {
        return is_not_there();
    }
    Ok(file(d.new_file(name)))
}

pub fn create<P: AsRef<Path>>(path: P) -> io::Result<File> {
    opened(path.as_ref(), true, true)
}

pub fn opens<P: AsRef<Path>>(_: &OpenOptions, path: P) -> io::Result<File> {
    opened(path.as_ref(), disk().creates, disk().empties)
}

pub fn creates(how: &mut OpenOptions, does: bool) -> &mut OpenOptions {
    disk().creates = does;
    how
}

pub fn empties(how: &mut OpenOptions, does: bool) -> &mut OpenOptions {
    disk().empties = does;
    how
}

pub fn write_at(f: &File, data: &[u8], at: u64) -> io::Result<()> {
    let d = disk();
    if !d.does() {
        return fails();
    }
    assert!(d.wrote.is_none());
    d.wrote = Some((of(f), at, data[0]));
    Ok(())
}

pub fn asks() -> io::Result<()> {
    match disk().does() {
        true => Ok(()),
        false => fails(),
    }
}

/// Whether nothing is lost of all there is.
pub fn sync_everything() -> bool {
    let d = disk();
    if !d.does() || d.tells {
        return false;
    }
    for name in &mut d.names[..how().called.len()] {
        name.kept = name.now;
        if let Some(n) = name.now {
            files()[n].synced = true;
        }
    }
    true
}

pub fn set_len(f: &File, len: u64) -> io::Result<()> {
    let its = &mut files()[of(f)];
    assert!(len < its.len, "only what's too much is cut off");
    if !disk().does() {
        return fails();
    }
    its.len = len;
    Ok(())
}

/// Only which file it is.
fn about(n: usize) -> io::Result<Metadata> {
    let mut it = MaybeUninit::<Metadata>::uninit();
    unsafe {
        it.as_mut_ptr().cast::<usize>().write(n);
        Ok(it.assume_init())
    }
}

fn is_of(it: &Metadata) -> usize {
    unsafe { std::ptr::from_ref(it).cast::<usize>().read() }
}

pub fn metadata(f: &File) -> io::Result<Metadata> {
    match disk().does() {
        true => about(of(f)),
        false => fails(),
    }
}

pub fn metadata_at<P: AsRef<Path>>(path: P) -> io::Result<Metadata> {
    match disk().at(path.as_ref()) {
        _ if !disk().does() => fails(),
        Some(n) => about(n),
        None => is_not_there(),
    }
}

pub fn dev(_: &Metadata) -> u64 {
    0
}

pub fn ino(it: &Metadata) -> u64 {
    is_of(it) as u64
}

pub fn len(it: &Metadata) -> u64 {
    files()[is_of(it)].len
}

/// If nothing is in it.
pub fn remove_dir<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let d = disk();
    let name = d.name(path.as_ref());
    for n in 0..how().called.len() {
        if how().called[n].1 == name && d.names[n].now.is_some() {
            return Err(io::ErrorKind::DirectoryNotEmpty.into());
        }
    }
    remove_file(path)
}

/// All of it, or only a part for now: the last byte says what's whole.
pub fn write(f: &mut File, data: &[u8]) -> io::Result<usize> {
    let d = disk();
    if !d.does() {
        return fails();
    }
    let n = kani::any_where(|n| 0 < *n && *n <= data.len());
    d.changes(of(f));
    files()[of(f)].has = data[n - 1];
    Ok(n)
}

/// A folder's names are there for good, or what's in a file. If that fails, some of it may be lost.
pub fn sync_all(f: &File) -> io::Result<()> {
    let (d, n) = (disk(), of(f));
    let done = d.does();
    let its = &mut files()[n];
    if !done || its.tells {
        its.tells = false;
        its.has = if kani::any() { TORN } else { its.has };
        return fails();
    }
    its.synced = true;
    for name in 0..how().called.len() {
        let dir = how().called[name].1;
        if dir < ROOM && d.names[dir].now == Some(n) {
            d.names[name].kept = d.names[name].now;
        }
    }
    Ok(())
}

pub fn remove_file<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let d = disk();
    let name = d.name(path.as_ref());
    if !d.does() {
        return fails();
    }
    if d.names[name].now.is_none() {
        return is_not_there();
    }
    d.loses(name);
    d.leads(name, None);
    Ok(())
}

/// What renaming and giving a second name ask first: which file it is. Or why not.
fn between(from: usize, to: usize, over: bool) -> Result<usize, io::ErrorKind> {
    let (d, how) = (disk(), how());
    if !d.does() {
        return Err(io::ErrorKind::Other);
    }
    let n = d.names[from].now.ok_or(io::ErrorKind::NotFound)?;
    if how.across && how.called[from].1 != how.called[to].1 {
        return Err(io::ErrorKind::CrossesDevices);
    }
    if !over && d.names[to].now.is_some() {
        return Err(io::ErrorKind::AlreadyExists);
    }
    Ok(n)
}

/// It's at one of the two, also if the computer stops. Whoever finds it in its new folder finds that
/// as well.
fn moves(from: &Path, to: &Path, over: bool) -> Result<(), io::ErrorKind> {
    let d = disk();
    let (from, to) = (d.name(from), d.name(to));
    let n = between(from, to, over)?;
    if d.names[to].now == Some(n) {
        // That's one file: both names stay.
        return Ok(());
    }
    d.loses(to);
    (d.names[from].now, d.names[to].now) = (None, Some(n));
    if kani::any() {
        (d.names[from].kept, d.names[to].kept) = (None, Some(n));
        let dir = how().called[to].1;
        d.names[dir].kept = d.names[dir].now;
    }
    Ok(())
}

/// Over whatever is there.
pub fn rename<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<()> {
    Ok(moves(from.as_ref(), to.as_ref(), true)?)
}

/// Not if something is there.
pub fn rename_new<P: Arg, Q: Arg, A: AsFd, B: AsFd>(
    _: A,
    from: P,
    _: B,
    to: Q,
    _: RenameFlags,
) -> rustix::io::Result<()> {
    if how().plain {
        return Err(Errno::INVAL);
    }
    // SAFETY: that's what it's called with.
    let (from, to) = unsafe { (addr_of!(from).cast::<&Path>(), addr_of!(to).cast::<&Path>()) };
    let done = unsafe { moves(*from, *to, false) };
    done.map_err(|e| match e {
        io::ErrorKind::CrossesDevices => Errno::XDEV,
        io::ErrorKind::AlreadyExists => Errno::EXIST,
        _ => Errno::IO,
    })
}

pub fn hard_link<P: AsRef<Path>, Q: AsRef<Path>>(from: P, to: Q) -> io::Result<()> {
    if !how().links {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let to = disk().name(to.as_ref());
    let linked = between(disk().name(from.as_ref()), to, false);
    // If it can do that, it does.
    kani::assume(linked != Err(io::ErrorKind::Other) || disk().stopped);
    let n = linked?;
    disk().leads(to, Some(n));
    Ok(())
}

/// A file that has this was to be moved. If that's `done` it's at the new place, or else where it was.
/// If the computer stopped it's at one of them, and where it was if that's where it is now. It's all
/// there, and nothing else was replaced.
pub fn is_somewhere(from: usize, to: usize, it: u8, done: bool) -> bool {
    let d = disk();
    let (is, was) = (d.has(to), d.has(from) == Some(it));
    let (stays, stayed) = (d.after(to), d.after(from) == Some(it));
    let whole = |has: Option<u8>| has == Some(it);
    let now = if done { whole(is) } else { was || d.stopped };
    // If it's still at both, or came from another disk, it's there for good.
    let good = whole(stays) || !done || !was && !how().across;
    now && (was || whole(is))
        && good
        && (stayed || !was && whole(stays))
        && [is, stays]
            .iter()
            .all(|has| has.is_none_or(|has| has == it || has == OTHER))
        && !d.harmed
}

/// In place of [`Spot::fill`]: what's proven of it.
pub fn fills<'a>(
    spot: &'a Spot,
    from: &Path,
    _: &dyn Fn() -> bool,
) -> io::Result<Option<&'a Path>> {
    let d = disk();
    let done = d.does() && kani::any();
    let (from, to) = (d.name(from), d.name(spot.path()));
    let n = d.names[from].now.unwrap();
    let its = files()[n].has;
    let some = |n: Option<usize>| n.filter(|_| kani::any());
    let was = d.names[to];
    d.names[from] = Name {
        now: some(Some(n)),
        kept: some(Some(n)),
    };
    // What someone else has there stays.
    if was.now.is_none() {
        d.names[to] = Name {
            now: some(Some(n)),
            kept: some(Some(n)),
        };
        let dir = how().called[to].1;
        d.names[dir].kept = some(d.names[dir].now);
    }
    kani::assume(is_somewhere(from, to, its, done));
    match done {
        true => Ok(Some(spot.path())),
        false if d.does() => Ok(None),
        false => fails(),
    }
}

/// Whatever has its number.
pub fn file(n: usize) -> File {
    unsafe { File::from_raw_fd(n as i32 + 3) }
}

pub fn of(file: &File) -> usize {
    (file.as_raw_fd() - 3) as usize
}

pub fn close(_: &mut OwnedFd) {}

/// What went wrong here is never more than a kind, or a number of the system's.
pub fn kind(e: &io::Error) -> io::ErrorKind {
    const { assert!(size_of::<io::Error>() == size_of::<u64>()) };
    // SAFETY: that's how it's kept.
    let bits: u64 = unsafe { std::ptr::from_ref(e).cast::<u64>().read() };
    match (bits >> 32) as i32 {
        kind if bits & 3 == 3 => unsafe { std::mem::transmute::<u8, io::ErrorKind>(kind as u8) },
        code if bits & 3 != 2 => panic!("{code}"),
        code if code == Errno::XDEV.raw_os_error() => io::ErrorKind::CrossesDevices,
        code if code == Errno::EXIST.raw_os_error() => io::ErrorKind::AlreadyExists,
        _ => io::ErrorKind::Other,
    }
}

/// No system's number that anyone asks for.
pub fn number(_: &io::Error) -> Option<i32> {
    None
}

/// Nothing is freed: whether that's right is Rust's matter, and there's much of it.
pub fn left<T: ?Sized, A: Allocator>(_: &mut Arc<T, A>) {}

pub fn left_all<T, A: Allocator>(_: &mut Vec<T, A>) {}

pub fn left_rest<T, A: Allocator>(_: &mut IntoIter<T, A>) {}

pub fn me() -> u32 {
    1
}

/// The one name that's made up.
pub fn text(_: std::fmt::Arguments) -> String {
    how().text.into()
}

/// Proofs in which nothing is freed.
macro_rules! kept {
    ($(#[$about:meta])* fn $name:ident() $what:block) => {
        $(#[$about])*
        #[kani::proof]
        #[kani::stub(<std::sync::Arc<u8> as std::ops::Drop>::drop, crate::engine::crash::left)]
        #[kani::stub(<std::vec::Vec<u8> as std::ops::Drop>::drop, crate::engine::crash::left_all)]
        #[kani::stub(<std::vec::IntoIter<u8> as std::ops::Drop>::drop, crate::engine::crash::left_rest)]
        fn $name() $what
    };
}
pub(crate) use kept;

/// Proofs on this disk.
macro_rules! on_disk {
    ($(#[$about:meta])* fn $name:ident() $what:block) => {
        crate::engine::crash::kept! {
        $(#[$about])*
        #[kani::stub(std::io::Error::kind, crate::engine::crash::kind)]
        #[kani::stub(std::io::Error::raw_os_error, crate::engine::crash::number)]
        #[kani::stub(std::process::id, crate::engine::crash::me)]
        #[kani::stub(std::fmt::format, crate::engine::crash::text)]
        #[kani::stub(std::path::Path::parent, crate::engine::crash::parent)]
        #[kani::stub(std::path::Path::exists, crate::engine::crash::exists)]
        #[kani::stub(crate::engine::fsio::taken, crate::engine::crash::taken)]
        #[kani::stub(crate::engine::fsio::Turn::on, crate::engine::crash::turn)]
        #[kani::stub(<crate::engine::fsio::Turn as std::ops::Drop>::drop, crate::engine::crash::is_over)]
        #[kani::stub(crate::drives::disk, crate::engine::crash::which)]
        #[kani::stub(blake3::hash, crate::engine::crash::hash)]
        #[kani::stub(rustix::fs::renameat_with, crate::engine::crash::rename_new)]
        #[kani::stub(std::fs::hard_link, crate::engine::crash::hard_link)]
        #[kani::stub(std::io::copy, crate::engine::crash::copy)]
        #[kani::stub(<&std::fs::File as std::io::Read>::read, crate::engine::crash::read)]
        #[kani::stub(std::fs::File::create, crate::engine::crash::create)]
        #[kani::stub(std::fs::create_dir_all, crate::engine::crash::create_dir_all)]
        #[kani::stub(std::fs::File::open, crate::engine::crash::open)]
        #[kani::stub(std::fs::OpenOptions::create, crate::engine::crash::creates)]
        #[kani::stub(std::fs::OpenOptions::truncate, crate::engine::crash::empties)]
        #[kani::stub(crate::engine::fsio::write_at, crate::engine::crash::write_at)]
        #[kani::stub(std::fs::remove_dir, crate::engine::crash::remove_dir)]
        #[kani::stub(std::fs::OpenOptions::open, crate::engine::crash::opens)]
        #[kani::stub(<std::fs::File as std::io::Write>::write, crate::engine::crash::write)]
        #[kani::stub(std::fs::File::sync_all, crate::engine::crash::sync_all)]
        #[kani::stub(std::fs::File::sync_data, crate::engine::crash::sync_all)]
        #[kani::stub(std::fs::File::set_len, crate::engine::crash::set_len)]
        #[kani::stub(std::fs::File::metadata, crate::engine::crash::metadata)]
        #[kani::stub(std::fs::metadata, crate::engine::crash::metadata_at)]
        #[kani::stub(std::fs::Metadata::len, crate::engine::crash::len)]
        #[kani::stub(<std::fs::Metadata as std::os::unix::fs::MetadataExt>::dev, crate::engine::crash::dev)]
        #[kani::stub(<std::fs::Metadata as std::os::unix::fs::MetadataExt>::ino, crate::engine::crash::ino)]
        #[kani::stub(std::fs::rename, crate::engine::crash::rename)]
        #[kani::stub(std::fs::remove_file, crate::engine::crash::remove_file)]
        #[kani::stub(<std::os::fd::OwnedFd as std::ops::Drop>::drop, crate::engine::crash::close)]
        fn $name() $what
        }
    };
}
pub(crate) use on_disk;
