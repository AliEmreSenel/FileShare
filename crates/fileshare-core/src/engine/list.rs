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

/// Any list there can be, for one file that nothing else is said of.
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
            mtime: None,
            mode: None,
        };
        let start = bytes.start;
        Listed {
            index,
            start,
            entry,
        }
    }

    /// The disk may fail, at any time.
    fn fails() -> Result<()> {
        match kani::any() {
            true => Err(Error::Closed),
            false => Ok(()),
        }
    }

    /// Any other one.
    pub fn other() -> Listed {
        let bytes: Range<u64> = kani::any()..kani::any();
        let apart = bytes.end <= one().bytes.start || one().bytes.end <= bytes.start;
        kani::assume(bytes.start <= bytes.end && bytes.end <= one().all && apart);
        let it = its(kani::any(), bytes);
        kani::assume(it.index != one().file && it.index < one().files);
        it
    }

    pub fn files(_: &List) -> u64 {
        one().files
    }

    pub fn bytes(_: &List) -> u64 {
        one().all
    }

    pub fn start(_: &List, index: u64) -> Result<u64> {
        fails()?;
        let it = one();
        if index >= it.files {
            return Ok(it.all);
        }
        let at = kani::any();
        kani::assume(at <= it.all);
        kani::assume(index != it.file || at == it.bytes.start);
        kani::assume(index != it.file + 1 || at == it.bytes.end);
        kani::assume(index >= it.file || at <= it.bytes.start);
        kani::assume(index <= it.file || at >= it.bytes.end);
        Ok(at)
    }

    pub fn get(it: &List, index: u64) -> Result<Listed> {
        match index < one().files {
            true => one_of(it, index),
            false => Err(Error::Closed),
        }
    }

    fn one_of(it: &List, index: u64) -> Result<Listed> {
        kani::assume(index < one().files);
        let bytes = span(it, index..index + 1)?;
        kani::assume(bytes.start <= bytes.end);
        Ok(its(index, bytes))
    }

    pub fn span(it: &List, files: Range<u64>) -> Result<Range<u64>> {
        let bytes = start(it, files.start)?..start(it, files.end)?;
        kani::assume(files.start > files.end || bytes.start <= bytes.end);
        Ok(bytes)
    }

    pub fn at(it: &List, byte: u64) -> Result<Listed> {
        if byte >= one().all {
            return Err(Error::Closed);
        }
        let index = kani::any();
        let of = one_of(it, index)?;
        kani::assume(of.bytes().contains(&byte));
        Ok(of)
    }

    /// What's done with one after the other is as many steps, so one of them is enough: the one that
    /// it's about, or any other.
    pub fn some(it: &List, files: Range<u64>, _: usize) -> Result<Vec<Listed>> {
        assert!(files.start < files.end && files.end <= one().files);
        let index = match files.contains(&one().file) {
            true => one().file,
            false => kani::any_where(|n| files.contains(n)),
        };
        Ok(vec![one_of(it, index)?])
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
        Ok(File::options().write(true).open(&self.path)?.sync_all()?)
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
