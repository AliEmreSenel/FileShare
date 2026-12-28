//! What a receiver knows of a transfer: which of its files and bytes it wants, has asked for, has
//! here, has for sure, and has where they belong. Nothing here waits for a disk or the network.

use super::{
    list::{List, Listed},
    ranges::Ranges,
    rules::Wanted,
    staged::{part_name, Kept, Span, Staged, Staging, Unsafe},
    volume::Volume,
};
use crate::{
    manifest::Hash,
    store::{path::One, FilePriority},
    wire::{Region, Why, MAX_FILES, MAX_WINDOW},
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

/// Files are cut in pieces so many bytes at a time, each time from the start on: then it can be
/// asked for anywhere in a file, and what's the same there gives the same pieces for everyone.
pub const WINDOW: u64 = if cfg!(test) { 64 << 10 } else { MAX_WINDOW };
/// So many small files are asked for at once.
const FILES: u64 = if cfg!(test) { 8 } else { MAX_FILES };

/// What came is made sure of after this.
pub(super) const SAVE_AFTER: Duration = Duration::from_secs(2);

/// Up to which file, why, and what to say of it if it's not up to the sender.
pub type Lack = (u64, Why, Option<String>);

/// Which piece is next: how soon its file is wanted, and where it is.
pub type Key = (u8, u64);

/// Which files the user wants, and which of them first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    #[serde(default, skip_serializing_if = "Ranges::is_empty")]
    pub skip: Ranges,
    #[serde(default, skip_serializing_if = "Ranges::is_empty")]
    pub high: Ranges,
    #[serde(default, skip_serializing_if = "Ranges::is_empty")]
    pub low: Ranges,
}

impl Choice {
    /// Lower comes first.
    fn rank(&self, file: u64) -> u8 {
        match file {
            f if self.high.has(f) => 0,
            f if self.low.has(f) => 2,
            _ => 1,
        }
    }

    /// None if they aren't all the same.
    pub fn of(&self, files: Range<u64>) -> Option<FilePriority> {
        let all = files.end - files.start;
        let of = |set: &Ranges| set.count_in(files.clone());
        match (of(&self.skip), of(&self.high), of(&self.low)) {
            (n, ..) if n == all => Some(FilePriority::Skip),
            (0, n, _) if n == all => Some(FilePriority::High),
            (0, _, n) if n == all => Some(FilePriority::Low),
            (0, 0, 0) => Some(FilePriority::Normal),
            _ => None,
        }
    }
}

/// What's kept on the disk of all this.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Got {
    pub choice: Choice,
    /// Bytes that are written and don't get lost, also those of files that have their place.
    pub safe: Ranges,
    /// Files that are where they belong.
    pub placed: Ranges,
    /// Files to go on without.
    pub left: Ranges,
    /// Files that are on their way there, and where that is: noted before they're moved.
    pub moving: BTreeMap<u64, One>,
    /// What those are called that couldn't have the name they were sent with.
    pub names: BTreeMap<u64, One>,
    /// The same for what's outermost: a folder that's there already is another one.
    pub tops: BTreeMap<String, String>,
}

/// Bytes of the tape that are asked for or checked as one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub at: u64,
    pub file: u64,
    /// Where the file begins.
    pub start: u64,
    pub len: u32,
    pub hash: Hash,
}

/// Where a piece is that's known and not here yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Where {
    /// It can be asked for.
    Todo,
    /// Someone here may have it.
    #[default]
    Seeking,
    Asked,
    Writing,
    /// The same as another one that's known, and comes with it.
    Twin,
}

/// A file that some of is here, and isn't in its place.
#[derive(Default)]
pub struct Open {
    pub bytes: Range<u64>,
    /// Some of what's in it counts as here: it's not to be made again.
    pub old: bool,
    pub handle: Option<Arc<Staged>>,
    /// Pieces that are written, but may not stay (see [`staged`](super::staged)).
    pub fresh: Vec<Span>,
    /// How much that is, since it was last saved.
    pub came: u64,
    /// Some of them were written before it was closed.
    pub again: bool,
    /// What says if one of these is lost.
    pub volume: Option<Arc<Volume>>,
    /// How often some of it was lost, or wasn't what the sender had said.
    pub lost: u32,
    pub wrong: u32,
    /// Since when some of it may have to be saved.
    pub since: Option<Instant>,
}

impl Open {
    fn staged(&mut self, file: u64, folder: &Path, staging: &Arc<Staging>) -> Arc<Staged> {
        let new = || Staged::new(folder.join(part_name(file)), self.old, staging.clone());
        self.handle.get_or_insert_with(|| Arc::new(new())).clone()
    }

    pub fn close(&mut self) {
        self.again |= !self.fresh.is_empty();
        self.volume = None;
        self.handle = None;
    }

    /// Of what does it say if some of what's new is lost?
    pub fn volume(&self) -> Option<Arc<Volume>> {
        let Some(handle) = &self.handle else {
            return self.volume.clone();
        };
        let known = |v: &Arc<Volume>| {
            let old = self.volume.as_ref();
            old.map_or(!self.again, |old| Arc::ptr_eq(old, v))
        };
        handle.volume().filter(known)
    }

    /// Not open any more, but all of it is about to be safe.
    pub fn rest(&mut self) {
        let volume = self.volume();
        self.close();
        self.volume = volume;
    }
}

#[derive(Default)]
pub struct Get {
    pub got: Got,
    /// Bytes that are written.
    pub here: Ranges,
    /// Bytes of files that aren't wanted, or that it goes on without.
    out: Ranges,
    /// Files that all is known or asked for of what they're made of. And of large ones the bytes,
    /// as long as it's only some.
    sought: Ranges,
    windows: BTreeMap<u64, Ranges>,
    /// Files that can't be had right now.
    pub held: BTreeMap<u64, Lack>,
    holds: Ranges,
    /// Pieces that are known and not here. Those to ask for, in order, and how many bytes that is.
    pub pieces: BTreeMap<u64, (Piece, Where)>,
    pub todo: BTreeSet<Key>,
    pub waiting: u64,
    /// The first that came to those since this was last looked at, and whether it was all new.
    pub again: Option<(Key, bool)>,
    /// The first of the pieces with each content, and those that are the same. Unless all are to be
    /// sent.
    same: HashMap<Hash, (u64, Vec<u64>)>,
    pub all_sent: bool,
    pub open: BTreeMap<u64, Open>,
    /// Files that are all here.
    pub ready: BTreeSet<u64>,
    /// Some of it isn't saved yet.
    pub changed: bool,
    pub staging: Arc<Staging>,
}

impl Get {
    pub fn new(got: Got, staging: Arc<Staging>) -> Self {
        Self {
            here: got.safe.clone(),
            got,
            staging,
            ..Self::default()
        }
    }

    // ----- files -----------------------------------------------------------

    /// How many files and bytes are wanted of so many, and how many files it goes without.
    pub fn wanted(&self, (files, bytes): (u64, u64)) -> Wanted {
        let (skip, left) = (&self.got.choice.skip, &self.got.left);
        let without = left.count() - skip.iter().map(|r| left.count_in(r)).sum::<u64>();
        Wanted {
            files: files.saturating_sub(skip.count()),
            bytes: bytes.saturating_sub(self.out.count()),
            without,
        }
    }

    /// How many bytes of those are here.
    pub fn bytes(&self) -> u64 {
        self.here.count() - self.out.iter().map(|r| self.here.count_in(r)).sum::<u64>()
    }

    pub fn files(&self) -> u64 {
        let (skip, placed) = (&self.got.choice.skip, &self.got.placed);
        placed.count() - skip.iter().map(|r| placed.count_in(r)).sum::<u64>()
    }

    /// The user wants these. Of a list that isn't all there, it has to be said once more then.
    pub fn choose(&mut self, choice: Choice, list: &List) -> Result<()> {
        let mut out = Ranges::default();
        let known = |r: Range<u64>| r.start.min(list.files())..r.end.min(list.files());
        for files in choice.skip.iter().chain(self.got.left.iter()) {
            out.insert(list.span(known(files))?);
        }
        let not: Vec<_> = choice.skip.iter().map(known).collect();
        self.got.choice = choice;
        self.out = out;
        self.changed = true;
        for files in not {
            self.unseek_all(files, list)?;
        }
        let all = std::mem::take(&mut self.todo);
        let again = all.iter().filter_map(|(_, at)| self.pieces.get(at));
        let again = again.map(|(p, _)| (self.got.choice.rank(p.file), p.at));
        self.todo = again.collect();
        self.again = Some(Default::default());
        Ok(())
    }

    /// Whether every file that's wanted has its place, or is left out.
    pub fn is_all(&self, files: u64) -> bool {
        self.got.moving.is_empty() && self.none_but(None, files)
    }

    /// The same, but for those that can't be had.
    pub fn is_stuck(&self, files: u64) -> bool {
        self.got.moving.is_empty() && self.none_but(Some(&self.holds), files)
    }

    fn none_but(&self, held: Option<&Ranges>, files: u64) -> bool {
        let Got {
            choice,
            placed,
            left,
            ..
        } = &self.got;
        let done = [&choice.skip, placed, left];
        let mut at = 0;
        while at < files {
            let next = done.into_iter().chain(held);
            let next = next.fold(at, |at, set| set.next_missing(at));
            if next == at {
                return false;
            }
            at = next;
        }
        true
    }

    /// Those that follow each other, are wanted next and that nothing is asked of yet.
    fn next_files(&self, rank: u8, files: u64) -> Option<Range<u64>> {
        let Choice { skip, high, low } = &self.got.choice;
        let not = [
            &self.sought,
            &self.got.placed,
            &self.got.left,
            &self.holds,
            skip,
        ];
        let mut at = 0;
        loop {
            let next = not.iter().fold(at, |at, set| set.next_missing(at));
            let next = match rank {
                0 => high.next(next)?.start,
                1 => low.next_missing(high.next_missing(next)),
                _ => low.next(next)?.start,
            };
            if next == at {
                break;
            }
            at = next;
        }
        if at >= files {
            return None;
        }
        let first = |set: &Ranges| set.next(at).map_or(files, |r| r.start);
        let end = not.into_iter().map(first).min().unwrap_or(files);
        let end = end.min(match rank {
            0 => high.next_missing(at),
            1 => first(high).min(first(low)),
            _ => low.next_missing(at),
        });
        Some(at..end.min(files))
    }

    /// What to ask the sender about next. It counts as asked for from now on.
    pub fn next_region(&mut self, list: &List) -> Result<Option<Region>> {
        for rank in 0..3 {
            while let Some(files) = self.next_files(rank, list.files()) {
                let one = list.get(files.start)?;
                if one.entry.size > WINDOW {
                    if let Some(bytes) = self.next_window(&one) {
                        let files = one.index..one.index + 1;
                        return Ok(Some(Region { files, bytes }));
                    }
                    continue;
                }
                let mut end = files.end.min(files.start + FILES);
                if one.start + WINDOW < list.bytes() {
                    // The one that this is in is too much, unless it's just its end.
                    end = end.min(list.at(one.start + WINDOW)?.index);
                }
                let files = files.start..end.max(files.start + 1);
                self.sought.insert(files.clone());
                let bytes = list.span(files.clone())?;
                return Ok(Some(Region { files, bytes }));
            }
        }
        Ok(None)
    }

    fn next_window(&mut self, of: &Listed) -> Option<Range<u64>> {
        let bytes = of.bytes();
        let sought = self.windows.entry(of.index).or_default();
        let next = loop {
            let at = sought.next_missing(bytes.start);
            if at >= bytes.end {
                break None;
            }
            let at = at - (at - bytes.start) % WINDOW;
            let window = at..bytes.end.min(at + WINDOW);
            sought.insert(window.clone());
            if !self.here.has_all(window.clone()) {
                break Some(window);
            }
        };
        if sought.has_all(bytes) {
            self.sought.insert(of.index..of.index + 1);
            self.windows.remove(&of.index);
        }
        next
    }

    /// What this byte is asked about with, if it's asked again.
    fn around(at: u64, of: &Listed) -> Region {
        let files = of.index..of.index + 1;
        let bytes = of.bytes();
        let from = at - (at - bytes.start) % WINDOW;
        let window = from..bytes.end.min(from + WINDOW);
        let bytes = if of.entry.size > WINDOW {
            window
        } else {
            bytes
        };
        Region { files, bytes }
    }

    /// Nothing is known of these any more: it has to be asked for again.
    pub fn unseek(&mut self, region: &Region, list: &List) -> Result<()> {
        let Region { files, bytes } = region;
        self.forget_all(bytes.clone());
        if files.end - files.start == 1 {
            let of = list.get(files.start)?;
            if of.entry.size > WINDOW {
                let known = self.sought.has(of.index).then(|| of.bytes());
                let windows = self.windows.entry(of.index).or_default();
                known.into_iter().for_each(|all| windows.insert(all));
                windows.remove(bytes.clone());
            }
        }
        self.sought.remove(files.clone());
        Ok(())
    }

    /// The same for all there is of some files.
    pub fn unseek_all(&mut self, files: Range<u64>, list: &List) -> Result<()> {
        self.forget_all(list.span(files.clone())?);
        self.windows.retain(|f, _| !files.contains(f));
        self.sought.remove(files);
        Ok(())
    }

    /// These can't be had for now. What was known of them is out of date by then.
    pub fn hold(
        &mut self,
        files: Range<u64>,
        why: Why,
        what: Option<String>,
        list: &List,
    ) -> Result<()> {
        // Those that are all here are no matter any more, unless they can't have their place.
        let here = self.ready.range(files.clone()).map(|f| *f..f + 1);
        let here = Ranges::from_iter(here.filter(|_| why != Why::Unsaved));
        let done = [&self.got.placed, &here, &self.got.left];
        let some = done.iter().fold(vec![files], |some, done| {
            let not = some
                .into_iter()
                .map(|r| done.missing(r).collect::<Vec<_>>());
            not.flatten().collect()
        });
        for files in some {
            self.holds.insert(files.clone());
            self.unseek_all(files.clone(), list)?;
            self.ready.retain(|f| !files.contains(f));
            self.held
                .insert(files.start, (files.end, why, what.clone()));
        }
        Ok(())
    }

    /// Try all of them once more.
    pub fn unhold(&mut self) {
        self.held.clear();
        self.holds = Ranges::default();
    }

    /// How many files that is, of those that are wanted.
    pub fn holds(&self) -> u64 {
        let skip = &self.got.choice.skip;
        let skipped = skip.iter().map(|r| self.holds.count_in(r));
        self.holds.count() - skipped.sum::<u64>()
    }

    pub fn is_held(&self, file: u64) -> bool {
        self.holds.has(file)
    }

    /// Go on without those that can't be had.
    pub fn leave_held(&mut self, list: &List) -> Result<()> {
        let all = std::mem::take(&mut self.holds);
        self.held.clear();
        let all: Vec<_> = all.iter().collect();
        all.into_iter()
            .try_for_each(|files| self.leave(files, list))
    }

    pub fn leave(&mut self, files: Range<u64>, list: &List) -> Result<()> {
        self.unseek_all(files.clone(), list)?;
        for files in self.got.placed.missing(files).collect::<Vec<_>>() {
            let open: Vec<_> = self.open.range(files.clone()).map(|(f, _)| *f).collect();
            for f in open {
                self.open.remove(&f);
                self.ready.remove(&f);
            }
            self.out.insert(list.span(files.clone())?);
            self.got.left.insert(files);
            self.changed = true;
        }
        Ok(())
    }

    // ----- pieces ----------------------------------------------------------

    /// This is what a region is made of, without files that they do `not` have. What's new of it is
    /// [`Where::Seeking`], and what comes back.
    pub fn known(
        &mut self,
        region: &Region,
        cuts: Vec<(u32, Hash)>,
        not: &Ranges,
        list: &List,
    ) -> Result<Vec<Piece>> {
        let wrong = || Error::malformed("those aren't the pieces of these files");
        let mut cuts = cuts.into_iter();
        let mut new = Vec::new();
        for of in list.some(region.files.clone(), usize::MAX)? {
            if not.has(of.index) {
                continue;
            }
            let bytes = of.bytes();
            let mut at = bytes.start.max(region.bytes.start);
            let end = bytes.end.min(region.bytes.end);
            let out = [&self.got.choice.skip, &self.got.left, &self.holds];
            let wanted = !out.iter().any(|set| set.has(of.index));
            while at < end {
                let (len, hash) = cuts.next().ok_or_else(wrong)?;
                let next = at + u64::from(len);
                if next > end {
                    return Err(wrong());
                }
                if wanted && !self.here.has_all(at..next) && !self.pieces.contains_key(&at) {
                    let (file, start) = (of.index, of.start);
                    let piece = Piece {
                        at,
                        file,
                        start,
                        len,
                        hash,
                    };
                    new.extend(self.add(piece).then_some(piece));
                }
                at = next;
            }
            if wanted {
                self.whole(&of);
            }
        }
        match cuts.next() {
            None => Ok(new),
            Some(_) => Err(wrong()),
        }
    }

    /// Whether it isn't the same as one that comes anyway.
    fn add(&mut self, piece: Piece) -> bool {
        let mut first = true;
        if !self.all_sent {
            let same = self.same.entry(piece.hash);
            same.and_modify(|(_, twins)| {
                twins.push(piece.at);
                first = false;
            })
            .or_insert_with(|| (piece.at, Vec::new()));
        }
        let place = if first { Where::Seeking } else { Where::Twin };
        self.pieces.insert(piece.at, (piece, place));
        first
    }

    /// If all of it is here, it's ready to be put in its place.
    fn whole(&mut self, of: &Listed) -> bool {
        let not = [&self.got.placed, &self.got.choice.skip];
        let not = not.iter().any(|set| set.has(of.index));
        let whole = !not && self.here.has_all(of.bytes());
        if whole {
            self.ready.insert(of.index);
            self.sought.insert(of.index..of.index + 1);
            self.windows.remove(&of.index);
            let open = self.open.entry(of.index).or_default();
            open.bytes = of.bytes();
            // Not too many at a time.
            if self.ready.len() > super::OPEN_TOGETHER {
                open.rest();
            }
        }
        whole
    }

    /// Move a piece to another state. None if it isn't known any more.
    pub fn put(&mut self, at: u64, to: Where) -> Option<Piece> {
        let (piece, place) = self.pieces.get_mut(&at)?;
        let (piece, was) = (*piece, std::mem::replace(place, to));
        let todo = (self.got.choice.rank(piece.file), at);
        if was == Where::Todo {
            self.todo.remove(&todo);
            self.waiting -= u64::from(piece.len);
        }
        if to == Where::Todo {
            self.todo.insert(todo);
            self.waiting += u64::from(piece.len);
            let new = was == Where::Seeking;
            let (first, some) = self.again.unwrap_or((todo, new));
            self.again = Some((first.min(todo), some || new));
        }
        Some(piece)
    }

    /// Where it is among those to ask for.
    pub fn key(&self, at: u64) -> Option<Key> {
        let (piece, _) = self.pieces.get(&at)?;
        Some((self.got.choice.rank(piece.file), at))
    }

    pub fn place(&self, at: u64) -> Option<Where> {
        self.pieces.get(&at).map(|(_, place)| *place)
    }

    /// It isn't wanted any more, or is here. One that's the same takes its place.
    pub fn forget(&mut self, at: u64) {
        self.put(at, Where::Twin);
        let Some((piece, _)) = self.pieces.remove(&at) else {
            return;
        };
        let Some((first, twins)) = self.same.get_mut(&piece.hash) else {
            return;
        };
        if *first != at {
            return twins.retain(|twin| *twin != at);
        }
        match twins.pop() {
            Some(next) => {
                *first = next;
                self.put(next, Where::Todo);
            }
            None => _ = self.same.remove(&piece.hash),
        }
    }

    fn forget_all(&mut self, bytes: Range<u64>) {
        let known: Vec<_> = self.pieces.range(bytes).map(|(at, _)| *at).collect();
        known.into_iter().for_each(|at| self.forget(at));
    }

    /// Where to write a piece that's here now, if it's wanted, and those that are the same.
    pub fn expects(&mut self, at: u64, len: u32, folder: &Path) -> Vec<Write> {
        let fits = |(p, place): &&(Piece, Where)| p.len == len && *place != Where::Writing;
        let Some((piece, _)) = self.pieces.get(&at).filter(fits).copied() else {
            return Vec::new();
        };
        let same = self.same.get_mut(&piece.hash);
        let twins = same.filter(|(first, _)| *first == at);
        let mut all = twins.map_or_else(Vec::new, |(_, twins)| std::mem::take(twins));
        all.insert(0, at);
        let write = |of: u64| {
            let piece = self.put(of, Where::Writing)?;
            let open = self.open.entry(piece.file).or_default();
            let to = open.staged(piece.file, folder, &self.staging);
            Some(Write {
                piece,
                to,
                copied: of != at,
            })
        };
        all.into_iter().filter_map(write).collect()
    }

    /// It's written. None if it wasn't wanted any more.
    pub fn wrote(&mut self, w: &Write, list: &List) -> Result<Option<Listed>> {
        let Piece {
            at,
            file,
            start,
            len,
            hash,
        } = w.piece;
        // Somewhere else by now: it was started over.
        let same = |o: &&mut Open| o.handle.as_ref().is_some_and(|h| Arc::ptr_eq(h, &w.to));
        let open = self.open.get_mut(&file).filter(same);
        let known = self.pieces.get(&at) == Some(&(w.piece, Where::Writing));
        let Some(open) = open.filter(|_| known) else {
            return Ok(None);
        };
        open.old = true;
        open.fresh.push(Span {
            at: at - start,
            len,
            hash,
        });
        open.came += u64::from(len);
        open.since.get_or_insert_with(Instant::now);
        self.here.insert(at..at + u64::from(len));
        self.forget(at);
        let of = list.get(file)?;
        self.whole(&of);
        Ok(Some(of))
    }

    /// It couldn't be written, or read here: it has to come once more.
    pub fn not_written(&mut self, at: u64) {
        if self.place(at) == Some(Where::Writing) {
            self.put(at, Where::Todo);
        }
    }

    /// The other side has something else there than what it said. How often that was so with this
    /// file.
    pub fn is_wrong(&mut self, piece: &Piece, list: &List) -> Result<u32> {
        self.unseek(&Self::around(piece.at, &list.get(piece.file)?), list)?;
        let open = self.open.entry(piece.file).or_default();
        open.wrong += 1;
        Ok(open.wrong)
    }

    // ----- what's here, for good --------------------------------------------

    /// Files with something that may not stay: those that have it for a while, or a lot of it, or
    /// `all`. And those that are all here, if they're to be `finished`.
    pub fn unsafe_ones(
        &mut self,
        (all, finished): (bool, bool),
        every: u64,
        folder: &Path,
    ) -> Vec<Unsafe> {
        let due = self.open.iter_mut().filter(|(f, o)| {
            let whole = self.ready.contains(f);
            let long = o.since.is_some_and(|since| since.elapsed() > SAVE_AFTER);
            let much = o.came >= every || long;
            let some = !o.fresh.is_empty() && (all || !whole && much);
            some || whole && finished
        });
        let due = due.take(super::SAFE_TOGETHER);
        let one = |(&file, o): (&u64, &mut Open)| {
            let to = o.staged(file, folder, &self.staging);
            let whole = self.ready.contains(&file) && finished;
            let of = Unsafe {
                file,
                to,
                pieces: o.fresh.clone(),
                again: o.again.into(),
                volume: o.volume(),
                whole: whole.then(|| o.bytes.end - o.bytes.start),
                lost: o.lost,
            };
            o.came = 0;
            if whole {
                o.close();
            }
            of
        };
        due.map(one).collect()
    }

    /// What became of making these safe: the files that are all here for good, and one that something
    /// is wrong with. If some of it was lost, that has to come once more.
    pub fn kept(&mut self, all: Vec<Kept>, list: &List) -> Result<Secured> {
        let mut out = Secured::default();
        for k in all {
            let Some(open) = self.open.get_mut(&k.file) else {
                continue;
            };
            // Some of it was lost since, and it may be another file by now. But if it's the same,
            // the disk won't say again that it failed.
            let new = open.lost != k.lost;
            let same = open.handle.as_ref().is_some_and(|h| Arc::ptr_eq(h, &k.to));
            if new && !(same && k.how.is_err()) {
                continue;
            }
            let of = list.get(k.file)?;
            let lost: Vec<Span> = match k.how {
                Ok(bad) => {
                    let safe = open.fresh.drain(..k.count.min(open.fresh.len()));
                    let (bad, safe): (Vec<_>, Vec<_>) = safe.partition(|s| bad.contains(&s.at));
                    for s in safe {
                        let at = of.start + s.at;
                        self.got.safe.insert(at..at + u64::from(s.len));
                        self.changed = true;
                    }
                    if open.fresh.is_empty() {
                        open.again = false;
                        open.volume = None;
                        open.since = None;
                    }
                    bad
                }
                Err(e) => {
                    open.close();
                    // If it isn't there, that has to be looked at. Or else it doesn't say which of
                    // them it was.
                    let there = e.kind() != std::io::ErrorKind::NotFound;
                    out.failed = Some((k.file, e));
                    if there {
                        std::mem::take(&mut open.fresh)
                    } else {
                        Vec::new()
                    }
                }
            };
            if !lost.is_empty() {
                out.lost = true;
                self.lose(
                    &of,
                    lost.iter().map(|s| s.at..s.at + u64::from(s.len)),
                    list,
                )?;
            }
            let safe = self.open.get(&k.file).is_some_and(|o| o.fresh.is_empty());
            if safe && self.ready.contains(&k.file) {
                out.whole.push(k.file);
            }
        }
        Ok(out)
    }

    /// These parts of a file aren't there after all.
    fn lose(
        &mut self,
        of: &Listed,
        which: impl Iterator<Item = Range<u64>>,
        list: &List,
    ) -> Result<()> {
        for r in which {
            let r = of.start + r.start..of.start + r.end;
            self.unseek(&Self::around(r.start, of), list)?;
            self.here.remove(r.clone());
            self.got.safe.remove(r);
            self.changed = true;
        }
        self.ready.remove(&of.index);
        if let Some(open) = self.open.get_mut(&of.index) {
            open.lost += 1;
        }
        Ok(())
    }

    /// Nothing that's here of these files is there.
    pub fn lose_files(&mut self, files: Range<u64>, list: &List) -> Result<()> {
        let bytes = list.span(files.clone())?;
        self.unseek_all(files.clone(), list)?;
        self.here.remove(bytes.clone());
        self.got.safe.remove(bytes);
        self.changed = true;
        for f in self.open.range(files).map(|(f, _)| *f).collect::<Vec<_>>() {
            self.open.remove(&f);
            self.ready.remove(&f);
        }
        Ok(())
    }

    /// Files that some of is here, without those that have their place: which, and how much of each
    /// there has to be at least.
    pub fn begun(&self, list: &List) -> Result<Vec<(Listed, u64)>> {
        let mut some = self.here.clone();
        for files in self.got.placed.iter().chain(self.got.left.iter()) {
            some.remove(list.span(files)?);
        }
        let mut out: Vec<(Listed, u64)> = Vec::new();
        let mut at = 0;
        while let Some(r) = some.next(at) {
            let of = list.at(r.start)?;
            at = r.end.min(of.bytes().end);
            let end = at - of.start;
            match out.last_mut().filter(|(last, _)| last.index == of.index) {
                Some((_, most)) => *most = end,
                None => out.push((of, end)),
            }
        }
        // Those without anything in them can only be told by where they were going.
        for f in self.got.moving.keys() {
            let of = list.get(*f)?;
            if of.entry.size == 0 {
                out.push((of, 0));
            }
        }
        Ok(out)
    }

    /// This one is there, and as long as it has to be.
    pub fn found(&mut self, of: &Listed) {
        self.open.entry(of.index).or_default().old = true;
        self.whole(of);
    }

    /// It's where it belongs, by a name of its own if that's another than it should have been.
    pub fn placed(&mut self, file: u64, name: Option<PathBuf>) {
        self.got.moving.remove(&file);
        self.got.placed.insert(file..file + 1);
        self.holds.remove(file..file + 1);
        self.got.names.extend(name.map(|name| (file, One(name))));
        self.open.remove(&file);
        self.ready.remove(&file);
        self.changed = true;
    }

    /// They're deleted again.
    pub fn forget_placed(&mut self) {
        (self.got.safe, self.got.placed, self.here) = Default::default();
        self.got.names.clear();
        self.changed = true;
    }
}

/// What came of making some of it safe.
#[derive(Default)]
pub struct Secured {
    /// Files of which all is here, for good.
    pub whole: Vec<u64>,
    /// Some has to be sent again.
    pub lost: bool,
    pub failed: Option<(u64, std::io::Error)>,
}

/// A piece to be written.
pub struct Write {
    pub piece: Piece,
    pub to: Arc<Staged>,
    /// It didn't have to come.
    pub copied: bool,
}

impl std::fmt::Debug for Write {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let Piece { at, file, .. } = self.piece;
        write!(f, "{at} of {file} {:?}", Arc::as_ptr(&self.to))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_has_an_order_if_all_in_it_have_the_same() {
        let some = |from, to| Ranges::from(from..to);
        let choice = Choice {
            skip: some(0, 3),
            high: some(3, 5),
            low: some(7, 9),
        };
        assert_eq!(choice.of(1..3), Some(FilePriority::Skip));
        assert_eq!(choice.of(3..5), Some(FilePriority::High));
        assert_eq!(choice.of(5..7), Some(FilePriority::Normal));
        assert_eq!(choice.of(8..9), Some(FilePriority::Low));
        for mixed in [0..4, 4..6, 6..9, 0..9] {
            assert_eq!(choice.of(mixed), None);
        }
    }
}
