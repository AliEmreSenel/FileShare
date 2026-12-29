//! The list of a transfer's files: there can be millions, so it's kept on the disk, in pages. All
//! files one after the other are one long tape: a file is found by its number, by a byte of the tape
//! that's in it, or by its folder.

use crate::{manifest::validate_rel_path, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::VecDeque,
    fs::File,
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    ops::Range,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// About how large a page is, before it's compressed. In tests a few files are several pages.
const PAGE: usize = if cfg!(test) { 256 } else { 64 << 10 };
/// The largest that's taken from someone else.
const MOST: usize = 1 << 20;
/// The longest tape: sums of two never overflow.
const MOST_BYTES: u64 = (1 << 60) - 1;
/// So many pages are kept in memory.
const KEPT: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// With its folders, and `/` between them.
    pub path: String,
    pub size: u64,
    /// When it was last changed, in seconds since 1970.
    pub mtime: Option<i64>,
    pub mode: Option<u32>,
}

/// One of them, and where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub index: u64,
    /// Its first byte on the tape.
    pub start: u64,
    pub entry: Entry,
}

impl Listed {
    pub fn bytes(&self) -> Range<u64> {
        self.start..self.start + self.entry.size
    }

    /// A part of it, and never of another one.
    pub fn part(&self, at: u64, len: u32) -> Range<u64> {
        let end = self.bytes().end;
        let at = (self.start + at).min(end);
        at..(at + u64::from(len)).min(end)
    }
}

/// What's directly in a folder: a file, or another folder and all that's in there.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Child {
    pub name: String,
    pub folder: bool,
    /// Which files that is.
    pub files: Range<u64>,
    pub bytes: Range<u64>,
}

/// Folder by folder: what's in one is never apart.
pub(super) fn order(a: &str, b: &str) -> Ordering {
    // So `/` is before anything else.
    let one = |c: u8| (c != b'/', c);
    a.bytes().map(one).cmp(b.bytes().map(one))
}

/// Whether that's the order of these two, and the second isn't in the first as if it were a folder.
fn may_follow(last: &str, path: &str) -> bool {
    let below = |p: &str| p.starts_with('/');
    order(last, path) == Ordering::Less && !path.strip_prefix(last).is_some_and(below)
}

struct Page {
    first: u64,
    start: u64,
    at: u64,
    len: usize,
}

struct Open {
    first: u64,
    /// Where each begins, and where the last one ends.
    starts: Vec<u64>,
    all: Vec<Entry>,
}

impl Open {
    fn new(first: u64, start: u64, all: Vec<Entry>) -> Self {
        let ends = all.iter().scan(start, |at, e| {
            *at += e.size;
            Some(*at)
        });
        let starts = [start].into_iter().chain(ends).collect();
        Self { first, starts, all }
    }
}

pub struct List {
    path: PathBuf,
    pages: Vec<Page>,
    end: u64,
    files: u64,
    bytes: u64,
    last: String,
    /// Those that go into the next page, and how much that is.
    next: (Vec<Entry>, usize),
    seen: Mutex<VecDeque<(usize, Arc<Open>)>>,
}

/// Any list there can be, for one file that nothing else is said of. What each question may be
/// answered with is said once: whatever that allows is looked at, and the real one is proven to
/// answer nothing else. Names aren't, as nothing in a transfer depends on them but where a file is put.
#[cfg(kani)]
pub(super) mod known {
    use super::*;
    use crate::engine::whole::one;

    /// Nothing in here is looked at.
    pub fn any() -> List {
        List::empty(PathBuf::new())
    }

    pub fn its(index: u64, bytes: Range<u64>) -> Listed {
        let entry = Entry {
            path: String::new(),
            size: bytes.end - bytes.start,
            mtime: kani::any(),
            mode: kani::any(),
        };
        let start = bytes.start;
        Listed {
            index,
            start,
            entry,
        }
    }

    /// The disk may fail, at any time. Or what's there isn't what it was.
    fn fails() -> Result<()> {
        match kani::any() {
            0u8 => Ok(()),
            1 => Err(io::ErrorKind::NotFound.into()).map_err(Error::Io),
            _ => Err(Error::Closed),
        }
    }

    pub fn files(_: &List) -> u64 {
        one().files
    }

    pub fn bytes(_: &List) -> u64 {
        one().all
    }

    pub fn may_start(index: u64, at: u64) -> bool {
        let it = one();
        at <= it.all
            && (index < it.files || at == it.all)
            && (index != it.file || at == it.bytes.start)
            && (index != it.file + 1 || at == it.bytes.end)
            && (index >= it.file || at <= it.bytes.start)
            && (index <= it.file || at >= it.bytes.end)
    }

    pub fn may_span(files: &Range<u64>, bytes: &Range<u64>) -> bool {
        let in_order = files.start > files.end || bytes.start <= bytes.end;
        in_order && may_start(files.start, bytes.start) && may_start(files.end, bytes.end)
    }

    pub fn may_be(index: u64, bytes: &Range<u64>) -> bool {
        index < one().files && may_span(&(index..index + 1), bytes)
    }

    fn any_of(index: u64) -> Result<Listed> {
        fails()?;
        let bytes = kani::any()..kani::any();
        kani::assume(may_be(index, &bytes));
        Ok(its(index, bytes))
    }

    pub fn start(_: &List, index: u64) -> Result<u64> {
        fails()?;
        Ok(kani::any_where(|at| may_start(index, *at)))
    }

    pub fn span(_: &List, files: Range<u64>) -> Result<Range<u64>> {
        fails()?;
        let bytes = kani::any()..kani::any();
        kani::assume(may_span(&files, &bytes));
        Ok(bytes)
    }

    pub fn get(_: &List, index: u64) -> Result<Listed> {
        match index < one().files {
            true => any_of(index),
            false => Err(Error::Closed),
        }
    }

    pub fn at(_: &List, byte: u64) -> Result<Listed> {
        if byte >= one().all {
            return Err(Error::Closed);
        }
        let of = any_of(kani::any())?;
        kani::assume(of.bytes().contains(&byte));
        Ok(of)
    }

    /// What's done with one after the other is as many steps, so one of them is enough: the one that
    /// it's about, or any other.
    pub fn some(_: &List, files: Range<u64>, _: usize) -> Result<Vec<Listed>> {
        assert!(files.start < files.end && files.end <= one().files);
        let index = match files.contains(&one().file) {
            true => one().file,
            false => kani::any_where(|n| files.contains(n)),
        };
        Ok(vec![any_of(index)?])
    }
}

impl List {
    fn empty(path: PathBuf) -> Self {
        Self {
            path,
            pages: Vec::new(),
            end: 0,
            files: 0,
            bytes: 0,
            last: String::new(),
            next: Default::default(),
            seen: Mutex::default(),
        }
    }

    /// A new one, in place of what was there.
    pub fn new(path: PathBuf) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        File::create(&path)?;
        Ok(Self::empty(path))
    }

    /// One that was there before, with so many files if it was all [saved](Self::save). If not, it
    /// ends where it isn't what it was.
    pub fn open(path: PathBuf, saved: Option<u64>) -> Result<Self> {
        let mut it = Self::empty(path);
        let Some(saved) = saved else {
            let rest = std::fs::read(&it.path)?;
            let mut rest = &rest[..];
            while let Some(page) = Self::next_page(&mut rest) {
                if it.take(page).is_err() {
                    break;
                }
            }
            return Ok(it);
        };
        let damaged = || Error::malformed("the list of files is damaged");
        let len = len_of(&it.path)?;
        while it.end < len {
            let mut head = [0; 24];
            read_at(&it.path, it.end, &mut head).map_err(|_| damaged())?;
            let [page, files, bytes] = Self::head(&head);
            let page = usize::try_from(page).ok().filter(|_| page < len);
            it.note(page.ok_or_else(damaged)?, files, bytes);
        }
        if (it.end, it.files) != (len, saved) {
            return Err(damaged());
        }
        Ok(it)
    }

    fn head(head: &[u8; 24]) -> [u64; 3] {
        let (all, _) = head.as_chunks::<8>();
        [0, 1, 2].map(|i| u64::from_le_bytes(all[i]))
    }

    fn next_page<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        let (head, page) = rest.split_first_chunk::<24>()?;
        *rest = page;
        let [len, ..] = Self::head(head);
        rest.split_off(..usize::try_from(len).ok()?)
    }

    fn note(&mut self, len: usize, files: u64, bytes: u64) {
        let (first, start, at) = (self.files, self.bytes, self.end + 24);
        self.pages.push(Page {
            first,
            start,
            at,
            len,
        });
        self.end = at + len as u64;
        self.files += files;
        self.bytes += bytes;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn files(&self) -> u64 {
        self.files
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn pages(&self) -> u64 {
        self.pages.len() as u64
    }

    /// The next one, in order.
    pub fn push(&mut self, entry: Entry) -> Result<()> {
        self.next.1 += entry.path.len() + 16;
        self.next.0.push(entry);
        match self.next.1 < PAGE {
            true => Ok(()),
            false => self.flush(),
        }
    }

    fn flush(&mut self) -> Result<()> {
        let (all, _) = std::mem::take(&mut self.next);
        if all.is_empty() {
            return Ok(());
        }
        self.add(&Self::packed(&all)?)
    }

    /// Nothing more comes. It's there after a crash, too.
    pub fn save(&mut self) -> Result<()> {
        self.flush()?;
        Ok(sync(&self.path)?)
    }

    /// The next page, as it is on the other device. What's in it may be anything.
    pub fn add(&mut self, page: &[u8]) -> Result<()> {
        let (end, last) = (self.end, self.last.clone());
        let head = self.take(page)?;
        let page = [head.map(u64::to_le_bytes).as_flattened(), page].concat();
        append(&self.path, end, &page).map_err(|e| {
            // Whoever adds it once more adds it here.
            let of = self.pages.pop().map_or(0, |p| p.first);
            (self.files, self.bytes, self.end) = (of, self.bytes - head[2], end);
            self.last = last;
            e.into()
        })
    }

    /// What's in it counts from now on, if it can be so.
    fn take(&mut self, page: &[u8]) -> Result<[u64; 3]> {
        let all = Self::read(page)?;
        if all.is_empty() {
            return Err(Error::malformed("a page without files"));
        }
        let mut bytes = self.bytes;
        let mut last = self.last.as_str();
        for e in &all {
            validate_rel_path(&e.path)?;
            if !may_follow(last, &e.path) {
                return Err(Error::malformed("files in the wrong order"));
            }
            last = &e.path;
            bytes = bytes.saturating_add(e.size);
        }
        if bytes > MOST_BYTES {
            return Err(Error::malformed("more than any disk can hold"));
        }
        let (files, bytes) = (all.len() as u64, bytes - self.bytes);
        self.last = last.to_string();
        self.note(page.len(), files, bytes);
        Ok([page.len() as u64, files, bytes])
    }

    fn packed(all: &[Entry]) -> Result<Vec<u8>> {
        Ok(zstd::bulk::compress(&postcard::to_stdvec(all)?, 3)?)
    }

    fn read(page: &[u8]) -> Result<Vec<Entry>> {
        let all = zstd::bulk::decompress(page, MOST);
        Ok(postcard::from_bytes(
            &all.map_err(|e| Error::malformed(e.to_string()))?,
        )?)
    }

    /// As it goes to the other device.
    pub fn raw(&self, n: u64) -> Result<Option<Vec<u8>>> {
        let page = usize::try_from(n).ok().and_then(|n| self.pages.get(n));
        let Some(page) = page else { return Ok(None) };
        let mut raw = vec![0; page.len];
        read_at(&self.path, page.at, &mut raw)?;
        Ok(Some(raw))
    }

    fn page(&self, n: usize) -> Result<Arc<Open>> {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = seen.iter().position(|(of, _)| *of == n) {
            let it = seen.remove(i).unwrap();
            seen.push_front(it.clone());
            return Ok(it.1);
        }
        let raw = self.raw(n as u64)?;
        let all = Self::read(&raw.ok_or_else(|| Error::malformed("no such page"))?)?;
        let Page { first, start, .. } = self.pages[n];
        let open = Arc::new(Open::new(first, start, all));
        seen.push_front((n, open.clone()));
        seen.truncate(KEPT);
        Ok(open)
    }

    fn one(page: &Open, i: usize) -> Listed {
        Listed {
            index: page.first + i as u64,
            start: page.starts[i],
            entry: page.all[i].clone(),
        }
    }

    pub fn get(&self, index: u64) -> Result<Listed> {
        if index >= self.files {
            return Err(Error::malformed("no such file"));
        }
        let page = self.page(self.pages.partition_point(|p| p.first <= index) - 1)?;
        Ok(Self::one(&page, (index - page.first) as usize))
    }

    /// Where the file begins, or the tape ends.
    pub fn start(&self, index: u64) -> Result<u64> {
        match index < self.files {
            true => Ok(self.get(index)?.start),
            false => Ok(self.bytes),
        }
    }

    pub fn span(&self, files: Range<u64>) -> Result<Range<u64>> {
        Ok(self.start(files.start)?..self.start(files.end)?)
    }

    /// The one that this byte is in.
    pub fn at(&self, byte: u64) -> Result<Listed> {
        if byte >= self.bytes {
            return Err(Error::malformed("no such byte"));
        }
        let page = self.page(self.pages.partition_point(|p| p.start <= byte) - 1)?;
        let i = page.starts.partition_point(|s| *s <= byte) - 1;
        Ok(Self::one(&page, i))
    }

    /// The first `most` of these at once.
    pub fn some(&self, files: Range<u64>, most: usize) -> Result<Vec<Listed>> {
        let mut some = Vec::new();
        for n in (files.start..files.end.min(self.files)).take(most) {
            some.push(self.get(n)?);
        }
        Ok(some)
    }

    /// The first after `from` that doesn't come `before` something, as those after it don't.
    fn first(&self, from: u64, before: impl Fn(&str) -> bool) -> Result<u64> {
        let (mut low, mut step) = (from, 1);
        let mut high = loop {
            let at = low.saturating_add(step).min(self.files);
            if at == self.files || !before(&self.get(at)?.entry.path) {
                break at;
            }
            (low, step) = (at, step * 2);
        };
        // What's at `low` is before it, or it's the first.
        while low + 1 < high {
            let mid = low + (high - low) / 2;
            match before(&self.get(mid)?.entry.path) {
                true => low = mid,
                false => high = mid,
            }
        }
        Ok(high)
    }

    /// The one with this path, folders and all.
    pub fn find(&self, path: &str) -> Result<Option<Listed>> {
        let before = |p: &str| order(p, path) == Ordering::Less;
        if self.files == 0 {
            return Ok(None);
        }
        let first = self.get(0)?;
        let found = match before(&first.entry.path) {
            false => first,
            true => match self.first(0, before)? {
                at if at == self.files => return Ok(None),
                at => self.get(at)?,
            },
        };
        Ok(Some(found).filter(|of| of.entry.path == path))
    }

    /// The files in this folder; in "" they all are.
    pub fn folder(&self, folder: &str) -> Result<Range<u64>> {
        if folder.is_empty() || self.files == 0 {
            return Ok(0..self.files);
        }
        let before = |p: &str| order(p, folder) == Ordering::Less;
        let from = match before(&self.get(0)?.entry.path) {
            true => self.first(0, before)?,
            false => 0,
        };
        Ok(from..self.within(from, folder)?)
    }

    /// Up to where those from this one on are in the folder.
    fn within(&self, from: u64, folder: &str) -> Result<u64> {
        let is_in = |p: &str| p.strip_prefix(folder).is_some_and(|p| p.starts_with('/'));
        match from < self.files && is_in(&self.get(from)?.entry.path) {
            true => self.first(from, is_in),
            false => Ok(from),
        }
    }

    /// What's directly in a folder, `most` at a time: from the file `from` on, where the last
    /// answer ended.
    pub fn browse(&self, folder: &str, from: u64, most: usize) -> Result<Vec<Child>> {
        let all = self.folder(folder)?;
        let mut at = all.start.max(from);
        let mut children = Vec::new();
        while at < all.end && children.len() < most {
            let Listed { entry, start, .. } = self.get(at)?;
            let skip = if folder.is_empty() {
                0
            } else {
                folder.len() + 1
            };
            let rest = &entry.path[skip..];
            let (name, more) = rest
                .split_once('/')
                .map_or((rest, false), |(n, _)| (n, true));
            let to = match more {
                true => self.within(at, &entry.path[..skip + name.len()])?,
                false => at + 1,
            };
            children.push(Child {
                name: name.to_string(),
                folder: more,
                files: at..to,
                bytes: start..self.start(to)?,
            });
            at = to;
        }
        Ok(children)
    }
}

/// Nobody waits long for that: it's next to all else that's saved, and not where the user's files
/// are.
fn read_at(path: &Path, at: u64, to: &mut [u8]) -> io::Result<()> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(at))?;
    file.read_exact(to)
}

fn len_of(path: &Path) -> io::Result<u64> {
    Ok(std::fs::metadata(path)?.len())
}

/// What's in this list so far is there after a crash, too.
pub(super) fn sync(path: &Path) -> io::Result<()> {
    File::options().write(true).open(path)?.sync_all()
}

/// What was written in part after the `end` is written over.
fn append(path: &Path, end: u64, page: &[u8]) -> io::Result<()> {
    let mut file = File::options().append(true).open(path)?;
    file.set_len(end)?;
    file.write_all(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, size: u64) -> Entry {
        Entry {
            path: path.into(),
            size,
            mtime: Some(5),
            mode: None,
        }
    }

    fn a_list(dir: &std::path::Path) -> List {
        let mut list = List::new(dir.join("list")).unwrap();
        for n in 0..40 {
            list.push(entry(&format!("a/{n:02}"), n % 3)).unwrap();
        }
        // What's in a folder is before what only begins like it.
        for path in ["a/x/1", "a/x/y/2", "a/x!", "a.txt", "b/z/1", "b/z/2"] {
            list.push(entry(path, 10)).unwrap();
        }
        list.save().unwrap();
        list
    }

    #[test]
    fn it_finds_files_by_number_byte_and_folder() {
        let dir = tempfile::tempdir().unwrap();
        let made = a_list(dir.path());
        let mut sent = List::new(dir.path().join("sent")).unwrap();
        assert!(made.pages() > 3);
        for n in 0..made.pages() {
            sent.add(&made.raw(n).unwrap().unwrap()).unwrap();
        }
        let opened = List::open(dir.path().join("sent"), Some(46)).unwrap();
        for list in [made, sent, opened] {
            assert_eq!((list.files(), list.bytes()), (46, 39 + 60));
            let mut start = 0;
            for n in 0..46 {
                let it = list.get(n).unwrap();
                assert_eq!((it.index, it.start), (n, start));
                assert_eq!(list.find(&it.entry.path).unwrap(), Some(it.clone()));
                for byte in it.bytes() {
                    assert_eq!(list.at(byte).unwrap(), it);
                }
                start += it.entry.size;
            }
            assert!(list.get(46).is_err() && list.at(99).is_err());
            assert_eq!(list.some(30..99, 12).unwrap().len(), 12);
            assert_eq!(list.some(40..99, 12).unwrap().len(), 6);
            assert_eq!(list.folder("a").unwrap(), 0..43);
            assert_eq!(list.folder("a/x").unwrap(), 40..42);
            assert_eq!(list.folder("b/z").unwrap(), 44..46);
            assert_eq!(list.folder("b/y").unwrap(), 44..44);
            assert!(list.folder("c").unwrap().is_empty());
            for no in ["", "A", "a", "a/x", "a/99", "b/y", "z"] {
                assert_eq!(list.find(no).unwrap(), None);
            }
            let names = |folder, from, most| {
                let all = list.browse(folder, from, most).unwrap();
                all.into_iter()
                    .map(|c| (c.name, c.folder, c.files))
                    .collect::<Vec<_>>()
            };
            let of = |n: &str, folder, files| (n.to_string(), folder, files);
            assert_eq!(
                names("", 0, 2),
                [of("a", true, 0..43), of("a.txt", false, 43..44)]
            );
            assert_eq!(names("", 44, 9), [of("b", true, 44..46)]);
            assert_eq!(
                names("a", 39, 2),
                [of("39", false, 39..40), of("x", true, 40..42)]
            );
            assert_eq!(list.browse("a/x", 0, 9).unwrap()[1].bytes, 49..59);
        }
    }

    /// Wherever it's cut, also between two pages.
    #[test]
    fn a_list_that_was_cut_is_damaged() {
        let dir = tempfile::tempdir().unwrap();
        let files = a_list(dir.path()).files();
        let all = std::fs::read(dir.path().join("list")).unwrap();
        let cut = dir.path().join("cut");
        for len in 0..=all.len() {
            std::fs::write(&cut, &all[..len]).unwrap();
            let opened = List::open(cut.clone(), Some(files));
            assert_eq!(opened.is_ok(), len == all.len(), "{len}");
        }
    }

    #[test]
    fn folders_are_in_order() {
        let mut all = vec![String::new()];
        for n in 0..=3 {
            let last = all.iter().filter(|p| p.len() == n);
            let longer = last.flat_map(|p| ["/", "a", "!", "\0", "é"].map(|c| format!("{p}{c}")));
            all.extend(longer.collect::<Vec<_>>());
        }
        for (a, b) in all.iter().flat_map(|a| all.iter().map(move |b| (a, b))) {
            assert_eq!(order(a, b), a.split('/').cmp(b.split('/')), "{a:?} {b:?}");
        }
    }

    #[test]
    fn what_someone_sends_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let mut list = List::new(dir.path().join("list")).unwrap();
        let page =
            |all: &[Entry]| zstd::bulk::compress(&postcard::to_stdvec(all).unwrap(), 3).unwrap();
        list.add(&page(&[entry("b", 1)])).unwrap();
        for wrong in [
            &[entry("a", 1)][..],
            &[entry("b", 1)],
            &[entry("c", 1), entry("c", 1)],
            &[entry("c", 1), entry("c/d", 1)],
            &[entry("../c", 1)],
            &[entry("c", u64::MAX)],
            &[],
        ] {
            assert!(list.add(&page(wrong)).is_err());
        }
        assert!(list.add(b"nonsense").is_err());
        // A page that can't be written comes once more.
        let (at, away) = (dir.path().join("list"), dir.path().join("away"));
        std::fs::rename(&at, &away).unwrap();
        assert!(matches!(
            list.add(&page(&[entry("c", 2)])),
            Err(Error::Io(_))
        ));
        std::fs::rename(&away, &at).unwrap();
        list.add(&page(&[entry("c", 2)])).unwrap();
        assert_eq!((list.files(), list.bytes()), (2, 3));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::whole::{any_one, one};

    /// What's in up to three pages: one or two files each. When each was last changed tells it from
    /// all others.
    static mut OPEN: [Option<Arc<Open>>; 3] = [None, None, None];

    fn opened(n: usize) -> Arc<Open> {
        let all = unsafe { &*std::ptr::addr_of!(OPEN) };
        all[n].clone().unwrap()
    }

    /// The disk may fail at any time.
    fn page(_: &List, n: usize) -> Result<Arc<Open>> {
        match kani::any() {
            true => Ok(opened(n)),
            false => Err(Error::Closed),
        }
    }

    /// Any list of so many pages, and where each of its files is: which one it is, and its bytes.
    fn a_list(pages: usize) -> (List, [(i64, Range<u64>); 6]) {
        let mut it = List::empty(PathBuf::new());
        let mut all = [const { (0, 0..0) }; 6];
        for page in 0..pages {
            let sizes: [u64; 2] = kani::any();
            let start = it.bytes;
            kani::assume(sizes[0] <= MOST_BYTES - start);
            kani::assume(sizes[1] <= MOST_BYTES - start - sizes[0]);
            let ends = [start + sizes[0], start + sizes[0] + sizes[1]];
            let which = page as i64 * 2;
            let one = |i: usize| Entry {
                mtime: Some(which + i as i64),
                ..entry(sizes[i])
            };
            let (starts, entries) = match kani::any() {
                true => (vec![start, ends[0]], vec![one(0)]),
                false => (vec![start, ends[0], ends[1]], vec![one(0), one(1)]),
            };
            let (first, files) = (it.files, entries.len());
            all[first as usize] = (which, start..ends[0]);
            if files == 2 {
                all[first as usize + 1] = (which + 1, ends[0]..ends[1]);
            }
            it.note(1, files as u64, ends[files - 1] - start);
            let open = Open {
                first,
                starts,
                all: entries,
            };
            unsafe { OPEN[page] = Some(Arc::new(open)) };
        }
        (it, all)
    }

    /// Whether this is that one, and what's proven with [`known`] is so for it as well: any of them is
    /// the one that it's about.
    fn is(of: &Listed, n: u64, all: &[(i64, Range<u64>); 6]) -> bool {
        let (which, bytes) = &all[n as usize];
        assert!(known::may_be(of.index, &of.bytes()));
        of.index == n && of.entry.mtime == Some(*which) && of.bytes() == *bytes
    }

    fn a_known_list(pages: usize) -> (List, [(i64, Range<u64>); 6]) {
        any_one();
        let (it, all) = a_list(pages);
        let one = one();
        kani::assume(one.files == it.files && one.all == it.bytes);
        kani::assume(one.bytes == all[one.file as usize].1);
        kani::cover!(it.bytes == MOST_BYTES, "however long the tape is");
        (it, all)
    }

    macro_rules! finds {
        ($(#[$about:meta])* fn $name:ident() $what:block) => {
            $(#[$about])*
            #[kani::proof]
            #[kani::unwind(5)]
            #[kani::stub(List::page, page)]
            fn $name() $what
        };
    }

    fn entry(size: u64) -> Entry {
        Entry {
            path: String::new(),
            size,
            mtime: None,
            mode: None,
        }
    }

    /// Each begins where the last one ends.
    #[kani::proof]
    #[kani::unwind(5)]
    fn files_of_a_page_follow_each_other() {
        let sizes: [u64; 3] = kani::any();
        let (first, start) = (kani::any(), kani::any());
        kani::assume(start < MOST_BYTES && sizes.iter().all(|size| *size < MOST_BYTES));
        let all = sizes.map(entry).into_iter().collect();
        let page = Open::new(first, start, all);
        assert!(page.first == first && page.all.len() == 3 && page.starts.len() == 4);
        assert!(page.starts[0] == start);
        let i: usize = kani::any_where(|i| *i < 3);
        assert!(page.all[i].size == sizes[i]);
        assert!(page.starts[i + 1] == page.starts[i] + sizes[i]);
        kani::cover!(sizes[i] == 0, "also an empty one");
        std::mem::forget(page);
    }

    /// What was sent of a page, as the disk has it: which one it is.
    fn raw(_: &List, n: u64) -> Result<Option<Vec<u8>>> {
        Ok(Some(vec![n as u8]))
    }

    fn read(page: &[u8]) -> Result<Vec<Entry>> {
        Ok(vec![entry(page[0].into())])
    }

    /// It's what was sent, and where it's known to be.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(List::raw, raw)]
    #[kani::stub(List::read, read)]
    fn a_page_is_read() {
        let mut it = List::empty(PathBuf::new());
        let (files, bytes) = (kani::any(), kani::any());
        kani::assume(files < MOST_BYTES && bytes < MOST_BYTES);
        it.note(1, files, bytes);
        it.note(1, 1, 1);
        let page = it.page(1).unwrap();
        assert!(page.first == files && page.starts[0] == bytes && page.all[0].size == 1);
        assert!(it.seen.lock().unwrap()[0].0 == 1);
        kani::cover!(true, "it's read");
        std::mem::forget((page, it));
    }

    /// Those that are still in memory are no others.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_page_is_remembered() {
        match kani::any() {
            true => remembers(0),
            false => remembers(1),
        }
    }

    fn remembers(n: usize) {
        let it = List::empty(PathBuf::new());
        for n in 0..2 {
            let page = Open::new(n as u64, 0, Vec::new());
            it.seen.lock().unwrap().push_back((n, Arc::new(page)));
        }
        let page = it.page(n).unwrap();
        assert!(page.first == n as u64);
        let seen = it.seen.lock().unwrap();
        assert!(seen.len() == 2 && seen[0].0 == n && seen[0].1.first == n as u64);
        assert!(seen[1].0 == 1 - n && seen[1].1.first == 1 - n as u64);
        kani::cover!(true, "it's there");
        std::mem::forget((page, seen));
        std::mem::forget(it);
    }

    finds! {
        fn a_file_is_found_by_its_number() {
            let (it, all) = a_known_list(3);
            let n = kani::any();
            match it.get(n) {
                Ok(of) => {
                    assert!(n < it.files && is(&of, n, &all));
                    kani::cover!(n == 5, "the last one is found");
                }
                Err(_) => kani::cover!(n < it.files, "it can't be read"),
            }
            std::mem::forget(it);
        }
    }

    finds! {
        /// It's the only one with that byte in it.
        fn a_file_is_found_by_its_byte() {
            let (it, all) = a_known_list(3);
            let byte = kani::any();
            match it.at(byte) {
                Ok(of) => {
                    assert!(of.index < it.files && is(&of, of.index, &all));
                    assert!(byte < it.bytes && of.bytes().contains(&byte));
                    kani::cover!(of.index == 5, "it's in the last one");
                }
                Err(_) => kani::cover!(byte < it.bytes, "it can't be read"),
            }
            std::mem::forget(it);
        }
    }

    finds! {
        fn a_file_begins_where_the_last_one_ends() {
            let (it, all) = a_known_list(3);
            let n = kani::any();
            match it.start(n) {
                Ok(at) => {
                    let of = &all[n.min(5) as usize].1;
                    assert!(at == if n < it.files { of.start } else { it.bytes });
                    assert!(known::may_start(n, at));
                    kani::cover!(n > it.files, "there's no such file");
                }
                Err(_) => kani::cover!(n < it.files, "it can't be read"),
            }
            std::mem::forget(it);
        }
    }

    finds! {
        /// The second time what's in the page may be in memory.
        fn files_have_all_bytes_between_them() {
            let (it, all) = a_known_list(2);
            let files = kani::any()..kani::any();
            let start = |n: u64| match n < it.files {
                true => all[n as usize].1.start,
                false => it.bytes,
            };
            if let Ok(bytes) = it.span(files.clone()) {
                assert!(bytes == (start(files.start)..start(files.end)));
                assert!(known::may_span(&files, &bytes));
                kani::cover!(files.end == 2 && files.start == 1, "of one");
            }
            std::mem::forget(it);
        }
    }

    static mut FAILS_AT: u64 = 9;

    /// Any one with that number.
    fn get(it: &List, n: u64) -> Result<Listed> {
        assert!(n < it.files);
        match n == unsafe { FAILS_AT } {
            true => Err(Error::Closed),
            false => Ok(known::its(n, 0..kani::any())),
        }
    }

    /// The first ones there are, each as it's found by its number, and none is left out.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(List::get, get)]
    fn some_follow_each_other() {
        let mut it = List::empty(PathBuf::new());
        it.files = 3;
        has_some(&it, 0..3, 3);
        has_some(&it, 0..3, 1);
        has_some(&it, 1..9, usize::MAX);
        has_some(&it, 1..2, 2);
        has_some(&it, 3..4, 1);
        has_some(&it, 2..1, 1);
        has_some(&it, 0..3, 0);
        unsafe { FAILS_AT = 1 };
        let some = it.some(0..3, 3);
        assert!(some.is_err());
        std::mem::forget((some, it));
    }

    fn has_some(it: &List, files: Range<u64>, most: usize) {
        let there = files.end.min(3).saturating_sub(files.start) as usize;
        let found = it.some(files.clone(), most);
        let Ok(some) = &found else { panic!() };
        assert!(some.len() == there.min(most));
        for n in 0..some.len() {
            assert!(some[n].index == files.start + n as u64);
        }
        kani::cover!(some.len() == 3, "all of them");
        kani::cover!(some.len() == 1 && there == 3, "no more than were asked for");
        std::mem::forget(found);
    }
}

/// What's done with the list's file, and what's in it then.
#[cfg(kani)]
mod written {
    use super::*;
    use crate::manifest::proofs::text;

    /// The pages in the file: where each is, what's said before it, and which one it is. How long
    /// the file is, and whether the disk fails.
    static mut DISK: [Option<(u64, [u64; 3], u8)>; 3] = [None; 3];
    static mut LEN: u64 = 0;
    static mut FAILS: bool = false;

    /// What's in the pages that there are: a name of one letter and a size. How many: two at most.
    static mut PAGES: [([(u8, u64); 2], usize); 3] = [([(0, 0); 2], 0); 3];
    /// The first letter that isn't taken for a name.
    static mut WRONG: u8 = 0;

    fn page(n: usize) -> ([(u8, u64); 2], usize) {
        unsafe { PAGES[n] }
    }

    /// Any page, though the same one each time. What isn't one is an error.
    fn read(page: &[u8]) -> Result<Vec<Entry>> {
        if page[0] > 2 {
            return Err(Error::Closed);
        }
        let (all, count) = self::page(page[0] as usize);
        let one = |(name, size): (u8, u64)| entry(name, size);
        Ok(match count {
            0 => Vec::new(),
            1 => vec![one(all[0])],
            _ => vec![one(all[0]), one(all[1])],
        })
    }

    fn letter(name: &str) -> u8 {
        name.as_bytes().first().copied().unwrap_or(0)
    }

    fn entry(name: u8, size: u64) -> Entry {
        let path = unsafe { String::from_utf8_unchecked(vec![name]) };
        Entry {
            path,
            size,
            mtime: None,
            mode: None,
        }
    }

    /// The third is made of what's put into the list.
    fn packed(all: &[Entry]) -> Result<Vec<u8>> {
        let one = |n: usize| {
            all.get(n)
                .map_or((0, 0), |e| (e.path.as_bytes()[0], e.size))
        };
        unsafe { PAGES[2] = ([one(0), one(1)], all.len()) };
        match kani::any() {
            true => Ok(vec![2]),
            false => Err(Error::Closed),
        }
    }

    fn is_name(path: &str) -> Result<()> {
        match path.as_bytes()[0] < unsafe { WRONG } {
            true => Ok(()),
            false => Err(Error::Closed),
        }
    }

    fn comes_after(last: &str, path: &str) -> bool {
        last.is_empty() || last.as_bytes()[0] < path.as_bytes()[0]
    }

    /// That's what the real one says of names of one letter.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(core::slice::memchr::memchr, crate::manifest::proofs::first)]
    fn letters_are_in_order() {
        let (last, path) = (text::<1>(), text::<1>());
        kani::assume(last != "/" && path != "/" && !path.is_empty());
        assert!(may_follow(last, path) == comes_after(last, path));
        kani::cover!(
            may_follow(last, path) && !last.is_empty(),
            "one after the other"
        );
    }

    /// It may fail before anything is written, or at any byte.
    fn append(_: &Path, end: u64, page: &[u8]) -> io::Result<()> {
        let head = List::head(page.first_chunk().unwrap());
        assert!(end <= unsafe { LEN } && page.len() as u64 == 24 + head[0]);
        let fails = unsafe { FAILS };
        let some = match fails {
            true if kani::any() => return Err(io::ErrorKind::Other.into()),
            true => kani::any_where(|n| *n <= page.len()),
            false => page.len(),
        };
        unsafe { LEN = end + some as u64 };
        let mut new = (some == page.len()).then_some((end, head, page[24]));
        for n in 0..3 {
            let was = unsafe { DISK[n] }.filter(|(at, ..)| *at < end);
            unsafe { DISK[n] = was.or_else(|| new.take()) };
        }
        match fails {
            true => Err(io::ErrorKind::Other.into()),
            false => Ok(()),
        }
    }

    /// How often it's read, and which time it's cut: that's said, so that nothing else is looked at.
    static mut READS: usize = 0;
    static mut CUT: usize = 9;

    /// Only what's before a page is read.
    fn read_at(_: &Path, at: u64, to: &mut [u8]) -> io::Result<()> {
        let n = unsafe { READS };
        unsafe { READS += 1 };
        let (its, head, _) = unsafe { DISK[n] }.unwrap();
        assert!(its == at && (at + 24 > unsafe { LEN }) == (n == unsafe { CUT }));
        if n == unsafe { CUT } {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        to.copy_from_slice(head.map(u64::to_le_bytes).as_flattened());
        Ok(())
    }

    fn read_all<P: AsRef<Path>>(_: P) -> io::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    /// Wherever what's left of the file ends: the next page is there if all of it is, and nothing is
    /// left out before the one after it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn a_page_that_was_cut_is_none() {
        let (all, len): ([u8; 28], usize) = (kani::any(), kani::any_where(|n| *n <= 28));
        let mut rest = &all[..len];
        let page = List::next_page(&mut rest);
        let long = u64::from_le_bytes(*all.first_chunk().unwrap());
        assert!(page.is_some() == (len >= 24 && long <= len as u64 - 24));
        if let Some(page) = page {
            let long = long as usize;
            assert!(page.len() == long && rest.len() == len - 24 - long);
            assert!(page.as_ptr() == all[24..].as_ptr());
            assert!(rest.as_ptr() == all[24 + long..].as_ptr());
            kani::cover!(long == 2 && len == 28, "there's more");
        }
        kani::cover!(len > 24 && page.is_none(), "it's cut");
    }

    /// How many pages are whole, and how many of them were taken.
    static mut WHOLE: u8 = 0;
    static mut TAKEN: u8 = 0;

    fn next_page<'a>(_: &mut &'a [u8]) -> Option<&'a [u8]> {
        let n = unsafe { TAKEN };
        if n == unsafe { WHOLE } {
            return None;
        }
        unsafe { TAKEN += 1 };
        Some([&[0][..], &[1], &[2]][n as usize])
    }

    fn len_of(_: &Path) -> io::Result<u64> {
        Ok(unsafe { LEN })
    }

    fn few() -> u64 {
        kani::any_where(|n| *n < 1 << 60)
    }

    /// A list with any files before, that nothing is said of but where the last page is: only their
    /// sums and the last name matter for what comes next. Or a new one.
    fn any(is_new: bool) -> List {
        let mut it = List::empty(PathBuf::new());
        unsafe { (PAGES, WRONG) = (kani::any(), kani::any()) };
        kani::assume(page(0).1 <= 2 && page(1).1 <= 2 && page(2).1 <= 2);
        if !is_new {
            let last = Page {
                first: few(),
                start: few(),
                at: few(),
                len: few() as usize,
            };
            (it.files, it.bytes) = (few(), few());
            kani::assume(last.first < it.files && last.start <= it.bytes);
            it.end = last.at + last.len as u64;
            it.pages.push(last);
            it.last = entry(kani::any_where(|name| *name > 0), 0).path;
        }
        unsafe { LEN = it.end };
        it
    }

    /// This page is its next one, and written.
    fn has(it: &mut List, n: u8) {
        let (all, count) = page(n as usize);
        kani::assume(count > 0);
        let mut bytes = 0;
        for (name, size) in all.into_iter().take(count) {
            let path = entry(name, 0).path;
            kani::assume(comes_after(&it.last, &path) && is_name(&path).is_ok());
            kani::assume(size <= MOST_BYTES - it.bytes - bytes);
            bytes += size;
            it.last = path;
        }
        let kept = (it.end, [1, count as u64, bytes], n);
        it.note(1, count as u64, bytes);
        unsafe { (DISK[n as usize], LEN) = (Some(kept), it.end) };
    }

    /// Only this page is new: it begins where all before it ends, has what's in it, and is where it's
    /// said to be.
    fn check(it: &List, before: (u64, u64, u64), n: usize, id: u8) {
        let (files, bytes, end) = before;
        let its = &it.pages[n];
        assert!((its.first, its.start, its.at) == (files, bytes, end + 24));
        let (all, count) = page(id as usize);
        let sum = all[0].1 + if count == 2 { all[1].1 } else { 0 };
        let [a, b, c] = unsafe { DISK };
        let is = |kept: Option<(u64, [u64; 3], u8)>| {
            kept.is_some_and(|(at, [len, files, bytes], which)| {
                let same = len == its.len as u64 && files == count as u64 && bytes == sum;
                at == end && same && which == id
            })
        };
        assert!(is(a) || is(b) || is(c));
        if n + 1 == it.pages.len() {
            let end = its.at + its.len as u64;
            assert!(sums(it) == (files + count as u64, bytes + sum, end));
            assert!(it.bytes <= MOST_BYTES);
            assert!(it.last.is_empty() || letter(&it.last) == all[count - 1].0);
        }
    }

    fn sums(it: &List) -> (u64, u64, u64) {
        (it.files, it.bytes, it.end)
    }

    macro_rules! writes {
        ($(#[$about:meta])* fn $name:ident() $what:block) => {
            $(#[$about])*
            #[kani::proof]
            #[kani::unwind(4)]
            #[kani::stub(List::read, read)]
            #[kani::stub(crate::manifest::validate_rel_path, is_name)]
            #[kani::stub(super::may_follow, comes_after)]
            #[kani::stub(super::append, append)]
            fn $name() $what
        };
    }

    writes! {
        /// Whatever someone sends: a page is there, or nothing changes.
        fn a_page_is_added_or_not() {
            either_way(is_added);
        }
    }

    fn either_way(does: fn(List)) {
        match kani::any() {
            true => does(any(true)),
            false => does(any(false)),
        }
    }

    fn is_added(mut it: List) {
        let (was, last, pages) = (sums(&it), letter(&it.last), it.pages.len());
        let id = kani::any();
        let added = it.add(&[id, 7]);
        if added.is_ok() {
            assert!(it.pages.len() == pages + 1 && !it.last.is_empty());
            check(&it, was, pages, id);
            let ([a, b], count) = page(id as usize);
            let wrong = unsafe { WRONG };
            assert!(last == 0 || last < a.0);
            assert!(a.0 < wrong && (count == 1 || a.0 < b.0 && b.0 < wrong));
            kani::cover!(count == 2, "it's added");
        } else {
            assert!(sums(&it) == was && letter(&it.last) == last && it.pages.len() == pages);
            assert!(unsafe { LEN } == was.2);
            kani::cover!(id < 3, "its files can't be");
            kani::cover!(id > 2, "it isn't a page");
        }
        std::mem::forget((added, it));
    }

    writes! {
        /// Whatever is written of it by then, it's added the next time.
        fn a_page_that_cannot_be_written_is_added_later() {
            is_added_later(any(false));
        }
    }

    writes! { fn a_first_page_that_cannot_be_written_is_added_later() { is_added_later(any(true)) } }

    fn is_added_later(mut it: List) {
        let (was, last, pages) = (sums(&it), letter(&it.last), it.pages.len());
        let id = kani::any();
        unsafe { FAILS = true };
        let first = it.add(&[id, 7]);
        // Others don't get better.
        kani::assume(matches!(first, Err(Error::Io(_))));
        assert!(sums(&it) == was && letter(&it.last) == last && it.pages.len() == pages);
        unsafe { FAILS = false };
        let again = it.add(&[id, 7]);
        assert!(again.is_ok() && it.pages.len() == pages + 1);
        check(&it, was, pages, id);
        kani::cover!(true, "the second time");
        std::mem::forget((first, again, it));
    }

    /// A list of two pages that's cut anywhere, and how many of them are all there.
    fn cut() -> (List, usize) {
        let mut it = any(true);
        has(&mut it, 0);
        let first = it.end;
        has(&mut it, 1);
        let len = kani::any_where(|n| *n <= it.end);
        unsafe { LEN = len };
        let whole = usize::from(len >= first) + usize::from(len == it.end);
        (it, whole)
    }

    macro_rules! opens {
        ($(#[$about:meta])* fn $name:ident() $what:block) => {
            $(#[$about])*
            #[kani::proof]
            #[kani::unwind(4)]
            #[kani::stub(List::read, read_one)]
            #[kani::stub(crate::manifest::validate_rel_path, was_name)]
            #[kani::stub(super::may_follow, came_after)]
            #[kani::stub(super::read_at, read_at)]
            #[kani::stub(super::len_of, len_of)]
            #[kani::stub(std::fs::read, read_all)]
            #[kani::stub(List::next_page, next_page)]
            fn $name() $what
        };
    }

    /// Pages of more than one file are added in the same way.
    fn read_one(page: &[u8]) -> Result<Vec<Entry>> {
        let ([(name, size), _], count) = self::page(page[0] as usize);
        assert!(count == 1);
        Ok(vec![entry(name, size)])
    }

    /// What's in a list was looked at when it was added.
    fn was_name(path: &str) -> Result<()> {
        assert!(path.as_bytes()[0] < unsafe { WRONG });
        Ok(())
    }

    fn came_after(last: &str, path: &str) -> bool {
        assert!(comes_after(last, path));
        true
    }

    /// If it's cut before the first page, or before the second, or anywhere else.
    fn opens_saved(cut_before: usize) {
        let (was, whole) = cut();
        let len = unsafe { LEN };
        let before = match len {
            1..24 => 0,
            26..49 => 1,
            _ => 9,
        };
        kani::assume(before == cut_before);
        unsafe { CUT = cut_before };
        let opened = List::open(PathBuf::new(), Some(was.files));
        assert!(opened.is_ok() == (whole == 2));
        if let Ok(it) = &opened {
            assert!(it.last.is_empty());
            assert!(it.pages.len() == 2);
            check(it, (0, 0, 0), 0, 0);
            let second = &was.pages[1];
            check(it, (second.first, second.start, second.at - 24), 1, 1);
        }
        kani::cover!(cut_before != 9 || whole == 2, "it's all there");
        kani::cover!(cut_before != 9 || whole == 1, "a page isn't");
        std::mem::forget((opened, was));
    }

    opens! { fn a_saved_list_is_all_there_or_damaged() { opens_saved(9) } }
    opens! { fn a_saved_list_that_ends_early_is_damaged() { opens_saved(0) } }
    opens! { fn a_saved_list_that_ends_in_between_is_damaged() { opens_saved(1) } }

    opens! {
        /// One that wasn't saved goes on after its last whole page.
        fn what_is_whole_of_a_list_is_kept() {
            let mut was = any(true);
            kani::assume(page(0).1 == 1);
            has(&mut was, 0);
            unsafe { WHOLE = 1 };
            let opened = List::open(PathBuf::new(), None);
            let Ok(it) = &opened else { panic!() };
            assert!(it.pages.len() == 1 && letter(&it.last) == page(0).0[0].0);
            check(it, (0, 0, 0), 0, 0);
            kani::cover!(true, "it's opened");
            std::mem::forget((opened, was));
        }
    }

    /// From this one on they aren't what they were.
    static mut WRONG_FROM: u8 = 9;

    /// What it does to the list is what [`List::add`] does.
    fn take(it: &mut List, page: &[u8]) -> Result<[u64; 3]> {
        assert!(page[0] as usize == it.pages.len());
        if page[0] == unsafe { WRONG_FROM } {
            return Err(Error::Closed);
        }
        it.note(1, 1, 1);
        Ok([1; 3])
    }

    /// Each that's whole is looked at as if it had just been sent, one after the other.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::stub(List::take, take)]
    #[kani::stub(List::next_page, next_page)]
    #[kani::stub(std::fs::read, read_all)]
    fn all_that_is_whole_is_kept() {
        for (whole, wrong, kept) in [(0, 9, 0), (3, 9, 3), (3, 1, 1)] {
            unsafe { (WHOLE, TAKEN, WRONG_FROM) = (whole, 0, wrong) };
            let opened = List::open(PathBuf::new(), None);
            let Ok(it) = &opened else { panic!() };
            assert!(
                it.pages.len() == kept && sums(it) == (kept as u64, kept as u64, kept as u64 * 25)
            );
            kani::cover!(kept == 3, "all of them");
            std::mem::forget(opened);
        }
    }

    /// Which page was added to the list.
    static mut ADDED: Option<u8> = None;

    fn add(_: &mut List, page: &[u8]) -> Result<()> {
        unsafe { ADDED = Some(page[0]) };
        match kani::any() {
            true => Ok(()),
            false => Err(Error::Closed),
        }
    }

    macro_rules! puts {
        ($(#[$about:meta])* fn $name:ident() $what:block) => {
            $(#[$about])*
            #[kani::proof]
            #[kani::unwind(4)]
            #[kani::stub(List::packed, packed)]
            #[kani::stub(List::add, add)]
            fn $name() $what
        };
    }

    puts! {
        /// What's put in waits for the next page, or is added with all that waits, in order.
        fn what_is_put_in_is_in_the_next_page() {
            let mut it = List::empty(PathBuf::new());
            let (first, new): ((u8, u64), (u8, u64)) = kani::any();
            it.next.0.push(entry(first.0, first.1));
            it.next.1 = kani::any_where(|n| *n >= 17 && *n < PAGE);
            let put = it.push(entry(new.0, new.1));
            is_put_in(&it, put, ([first, new], 2));
        }
    }

    puts! {
        fn what_is_put_in_first_waits() {
            let mut it = List::empty(PathBuf::new());
            let new: (u8, u64) = kani::any();
            let put = it.push(entry(new.0, new.1));
            assert!(put.is_ok() && it.next.0.len() == 1 && it.next.1 < PAGE);
            assert!(unsafe { ADDED }.is_none());
            // When there's no more, it's all that's in the last page.
            let put = it.flush();
            is_put_in(&it, put, ([new, (0, 0)], 1));
        }
    }

    fn is_put_in(it: &List, put: Result<()>, all: ([(u8, u64); 2], usize)) {
        let added = unsafe { ADDED };
        if it.next.0.is_empty() {
            assert!(it.next.1 == 0 && (added == Some(2) || put.is_err()));
            let ([a, b], count) = page(2);
            assert!(count == all.1 && a == all.0[0] && b == all.0[1]);
            kani::cover!(put.is_ok(), "it's a page");
            kani::cover!(put.is_err(), "it isn't there");
        } else {
            assert!(put.is_ok() && added.is_none());
            assert!(it.next.0.len() == all.1 && it.next.1 < PAGE);
        }
        std::mem::forget(put);
    }
}

/// No two files of a list ever have the same place, and none is where another one has its folder.
#[cfg(kani)]
mod names {
    use super::*;
    use crate::{
        engine::{get::Got, small, take::place_of},
        manifest::proofs::text,
    };

    /// Any of those that are taken from someone: no part of them is empty.
    fn path<const N: usize>() -> &'static str {
        let path = text::<N>();
        let all = path.as_bytes();
        for n in 0..=N {
            let ends = |n: usize| n >= all.len() || all[n] == b'/';
            kani::assume(n > all.len() || !ends(n) || n > 0 && !ends(n - 1));
        }
        path
    }

    fn are_apart(a: &[u8], b: &[u8]) -> bool {
        let within = |a: &[u8], b: &[u8]| b.starts_with(a) && b.get(a.len()) == Some(&b'/');
        a != b && !within(a, b) && !within(b, a)
    }

    /// What's checked of each and the next is so for each and all after it.
    #[kani::proof]
    #[kani::unwind(7)]
    #[kani::stub(core::slice::memchr::memchr, crate::manifest::proofs::first)]
    fn who_follows_the_last_follows_all() {
        let (first, last, new) = (path::<5>(), path::<5>(), path::<5>());
        kani::assume(may_follow(first, last) && may_follow(last, new));
        assert!(may_follow(first, new));
        assert!(are_apart(first.as_bytes(), new.as_bytes()));
        kani::cover!(
            first.contains('/') && new.contains('/'),
            "both are in folders"
        );
    }

    fn joined(_: &Path, path: &str) -> Result<PathBuf> {
        Ok(path.into())
    }

    /// Also if their folders have other names here, as long as each has one of its own.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(core::slice::memchr::memchr, crate::manifest::proofs::first)]
    #[kani::stub(crate::manifest::safe_join, joined)]
    fn they_are_apart_under_other_names() {
        let (a, b): ([u8; 3], [u8; 3]) = kani::any();
        let (in_a, in_b): (bool, bool) = kani::any();
        // A folder and what's in it, or only a name.
        let its = |of: &[u8; 3], within| {
            String::from_utf8(match within {
                true => vec![of[0], b'/', of[2]],
                false => vec![of[0]],
            })
        };
        let is = |c: u8| c < 128 && c != b'/';
        kani::assume(is(a[0]) && is(a[2]) && is(b[0]) && is(b[2]));
        let (path_a, path_b) = (its(&a, in_a).unwrap(), its(&b, in_b).unwrap());
        kani::assume(are_apart(path_a.as_bytes(), path_b.as_bytes()));
        // Whoever isn't in a folder has the name that it has in the list.
        let (new_a, new_b): (u8, u8) = kani::any();
        kani::assume(is(new_a) && is(new_b) && (new_a == new_b) == (a[0] == b[0]));
        kani::assume((in_a || new_a == a[0]) && (in_b || new_b == b[0]));
        let name = |c: u8| String::from_utf8(vec![c]).unwrap();
        let of = |within: bool, old, new| within.then(|| (name(old), name(new)));
        let second = of(in_b && !(in_a && a[0] == b[0]), b[0], new_b);
        let got = Got {
            tops: small::BTreeMap::of([of(in_a, a[0], new_a), second, None]),
            ..Default::default()
        };
        let at = |path: String| {
            let mut of = known::its(0, 0..0);
            of.entry.path = path;
            let at = place_of(Path::new(""), &got, &of).unwrap();
            at.into_os_string().into_encoded_bytes()
        };
        let (at_a, at_b) = (at(path_a), at(path_b));
        assert!(at_a[0] == new_a && at_b[0] == new_b && are_apart(&at_a, &at_b));
        kani::cover!(in_a && in_b && a[0] == b[0], "in the same folder");
        kani::cover!(in_a && in_b && a[0] != b[0], "in two");
        kani::cover!(in_a && !in_b, "one in a folder, and one that isn't");
    }
}
