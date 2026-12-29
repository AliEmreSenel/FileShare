//! What a receiver knows of a transfer: which of its files and bytes it wants, has asked for, has
//! here, has for sure, and has where they belong. Nothing here waits for a disk or the network.

pub use super::pieces::{Key, Piece, Where};
#[cfg(kani)]
use super::small::{self, Arc, BTreeMap, BTreeSet};
use super::{
    list::{List, Listed},
    pieces::Pieces,
    ranges::{first_in_none, Ranges},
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
#[cfg(not(kani))]
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use std::{
    ops::Range,
    path::{Path, PathBuf},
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
/// From which file on.
pub type Held = BTreeMap<u64, Lack>;
#[cfg(not(kani))]
pub type Few<T> = Vec<T>;
#[cfg(kani)]
pub type Few<T> = small::Vec<T>;
/// Pieces of a file that may not stay.
pub type Fresh = Few<Span>;
/// Files that some of is here, and how much of each has to be there.
pub type Begun = Few<(u64, u64)>;
/// Where files are on their way to.
pub type Moving = BTreeMap<u64, One>;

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
    pub moving: Moving,
    /// What those are called that couldn't have the name they were sent with.
    pub names: BTreeMap<u64, One>,
    /// The same for what's outermost: a folder that's there already is another one.
    pub tops: BTreeMap<String, String>,
}

/// A file that some of is here, and isn't in its place.
#[derive(Default)]
pub struct Open {
    bytes: Range<u64>,
    /// Some of what's in it counts as here: it's not to be made again.
    old: bool,
    handle: Option<Arc<Staged>>,
    /// Pieces that are written, but may not stay (see [`staged`](super::staged)).
    fresh: Fresh,
    /// How much that is, since it was last saved.
    pub came: u64,
    /// Some of them were written before it was closed.
    again: bool,
    /// What says if one of these is lost.
    volume: Option<Arc<Volume>>,
    /// How often some of it was lost, or wasn't what the sender had said.
    lost: u32,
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
    pub held: Held,
    holds: Ranges,
    /// Pieces that are known and not here.
    pub pieces: Pieces,
    /// Also those that are the same as others.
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

    /// Nothing counts but what's saved, as after a restart.
    pub fn starts_over(&mut self, list: &List) -> Result<()> {
        let got = std::mem::take(&mut self.got);
        let choice = got.choice.clone();
        // Some may still be written.
        let turn = self.pieces.turn + 1;
        *self = Self::new(got, self.staging.clone());
        self.pieces.turn = turn;
        self.choose(choice, list)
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

    /// The user wants these. Of a list that isn't all there, it has to be said once more then. If it
    /// can't be read, nothing changes.
    pub fn choose(&mut self, choice: Choice, list: &List) -> Result<()> {
        let known = |r: Range<u64>| r.start.min(list.files())..r.end.min(list.files());
        let (mut out, mut not) = (Ranges::default(), Vec::new());
        for files in self.got.left.iter().map(known) {
            out.insert(list.span(files)?);
        }
        for files in choice.skip.iter().map(known) {
            let bytes = list.span(files.clone())?;
            out.insert(bytes.clone());
            not.push((files, bytes));
        }
        self.got.choice = choice;
        self.out = out;
        self.changed = true;
        for (files, bytes) in not {
            self.unseek_these(files, bytes);
        }
        self.pieces.sort(|file| self.got.choice.rank(file));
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
        let Got { placed, left, .. } = &self.got;
        let done = [&self.got.choice.skip, placed, left];
        let done: Vec<_> = done.into_iter().chain(held).collect();
        first_in_none(&done, None, files).is_none()
    }

    /// Those that follow each other, are wanted next and that nothing is asked of yet.
    fn next_files(&self, files: u64) -> Option<Range<u64>> {
        let Got { placed, left, .. } = &self.got;
        let Choice { skip, high, low } = &self.got.choice;
        let not = [&self.sought, placed, left, &self.holds, skip, high, low];
        first_in_none(&not[..5], Some(high), files)
            .or_else(|| first_in_none(&not, None, files))
            .or_else(|| first_in_none(&not[..5], Some(low), files))
    }

    /// What to ask the sender about next. It counts as asked for from now on. If it's no bytes at
    /// all, there's nothing to say of it.
    pub fn next_region(&mut self, list: &List) -> Result<Option<Region>> {
        let Some(files) = self.next_files(list.files()) else {
            return Ok(None);
        };
        let one = list.get(files.start)?;
        let of_it = |bytes: Option<Range<u64>>| Region {
            files: one.index..one.index + 1,
            bytes: bytes.unwrap_or(one.start..one.start),
        };
        // It couldn't be saved before.
        if one.entry.size > 0 && self.whole(&one) {
            return Ok(Some(of_it(None)));
        }
        if one.entry.size > WINDOW {
            return Ok(Some(of_it(self.next_window(&one))));
        }
        let mut end = files.end.min(files.start + FILES);
        if one.start + WINDOW < list.bytes() {
            // The one that this is in is too much, unless it's just its end.
            end = end.min(list.at(one.start + WINDOW)?.index);
        }
        let files = files.start..end.max(files.start + 1);
        let bytes = list.span(files.clone())?;
        self.sought.insert(files.clone());
        if bytes.is_empty() {
            // There's nothing to know of these.
            for of in list.some(files.clone(), usize::MAX)? {
                self.whole(&of);
            }
        }
        Ok(Some(Region { files, bytes }))
    }

    fn next_window(&mut self, of: &Listed) -> Option<Range<u64>> {
        let sought = self.windows.entry(of.index).or_default();
        let next = next_window(sought, &self.here, of.bytes());
        if sought.has_all(of.bytes()) {
            self.sought.insert(of.index..of.index + 1);
            self.windows.remove(&of.index);
        }
        next
    }

    /// What this byte is asked about with, if it's asked again.
    fn around(at: u64, of: &Listed) -> Region {
        let files = of.index..of.index + 1;
        let bytes = match of.entry.size > WINDOW {
            true => window(at, &of.bytes()),
            false => of.bytes(),
        };
        Region { files, bytes }
    }

    /// Nothing is known of these any more: it has to be asked for again.
    pub fn unseek(&mut self, region: &Region, list: &List) {
        let Region { files, bytes } = region;
        let file = files.start;
        self.pieces.forget_all(bytes.clone());
        if files.end - file == 1 {
            let all = list.get(file).map(|of| of.bytes());
            match all.ok().filter(|all| all.end - all.start > WINDOW) {
                Some(all) => {
                    let known = self.sought.has(file).then_some(all);
                    let windows = self.windows.entry(file).or_default();
                    known.into_iter().for_each(|all| windows.insert(all));
                    windows.remove(bytes.clone());
                }
                // If that can't be read, it's all of the file.
                None => _ = self.windows.remove(&file),
            }
        }
        self.sought.remove(files.clone());
    }

    /// The same for all there is of some files.
    pub fn unseek_all(&mut self, files: Range<u64>, list: &List) -> Result<()> {
        let bytes = list.span(files.clone())?;
        self.unseek_these(files, bytes);
        Ok(())
    }

    fn unseek_these(&mut self, files: Range<u64>, bytes: Range<u64>) {
        self.pieces.forget_all(bytes);
        self.windows.retain(|f, _| !files.contains(f));
        self.sought.remove(files);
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
        let mut some = Ranges::without(files.clone(), &[&self.got.placed, &self.got.left]);
        if why != Why::Unsaved {
            let here = self.ready.range(files);
            here.for_each(|f| some.remove(*f..f + 1));
        }
        for files in some.iter() {
            self.unseek_all(files.clone(), list)?;
            self.holds.insert(files.clone());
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

    /// Go on without those that can't be had.
    pub fn leave_held(&mut self, list: &List) -> Result<()> {
        let all = std::mem::take(&mut self.holds);
        self.held.clear();
        for files in all.iter() {
            self.leave(files, list)?;
        }
        Ok(())
    }

    pub fn leave(&mut self, files: Range<u64>, list: &List) -> Result<()> {
        self.unseek_all(files.clone(), list)?;
        for files in Ranges::without(files, &[&self.got.placed]).iter() {
            self.out.insert(list.span(files.clone())?);
            self.closes(&files);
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
    ) -> Result<Few<Piece>> {
        let wrong = || Error::malformed("those aren't the pieces of these files");
        let mut cuts = cuts.into_iter();
        let mut new = Few::default();
        for of in list.some(region.files.clone(), usize::MAX)? {
            if not.has(of.index) {
                continue;
            }
            let bytes = of.bytes();
            let mut at = bytes.start.max(region.bytes.start);
            let end = bytes.end.min(region.bytes.end);
            let out = [&self.got.choice.skip, &self.got.left, &self.holds];
            let wanted = !out.iter().any(|set| set.has(of.index));
            let rank = self.got.choice.rank(of.index);
            while at < end {
                let (len, hash) = cuts.next().ok_or_else(wrong)?;
                let next = at + u64::from(len);
                if next > end {
                    return Err(wrong());
                }
                let known = self.pieces.last_in(at..next);
                if known.as_ref().is_some_and(|known| *known != (at..next)) {
                    // It was cut otherwise the last time.
                    return Err(wrong());
                }
                if wanted && known.is_none() && !self.here.has_all(at..next) {
                    if self.here.has_some(at..next) {
                        return Err(wrong());
                    }
                    let (file, start) = (of.index, of.start);
                    let piece = Piece {
                        at,
                        file,
                        start,
                        len,
                        hash,
                        turn: 0,
                    };
                    let is_new = self.pieces.add(piece, rank, !self.all_sent);
                    new.extend(is_new.then_some(piece));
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

    /// If all of it is here, it's ready to be put in its place.
    fn whole(&mut self, of: &Listed) -> bool {
        let not = [&self.got.placed, &self.got.choice.skip];
        let not = not.iter().any(|set| set.has(of.index));
        let whole = !not && self.here.has_all(of.bytes());
        if whole {
            self.ready.insert(of.index);
            // Nothing of it has to come any more.
            self.pieces.forget_all(of.bytes());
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

    /// Where to write a piece that's here now, if it's wanted, and those that are the same.
    pub fn expects(&mut self, at: u64, len: u32, folder: &Path) -> Vec<Write> {
        let write = |piece: Piece| {
            let open = self.open.entry(piece.file).or_default();
            let to = open.staged(piece.file, folder, &self.staging);
            let copied = piece.at != at;
            Write { piece, to, copied }
        };
        self.pieces.comes(at, len).into_iter().map(write).collect()
    }

    /// It's written. None if it wasn't wanted any more.
    pub fn wrote(&mut self, w: &Write, list: &List) -> Result<Option<Listed>> {
        let Piece {
            at,
            file,
            start,
            len,
            hash,
            ..
        } = w.piece;
        // Somewhere else by now: it was started over.
        let same = |o: &&mut Open| o.handle.as_ref().is_some_and(|h| Arc::ptr_eq(h, &w.to));
        let open = self.open.get_mut(&file).filter(same);
        let known = self.pieces.is_written(&w.piece);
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
        self.pieces.done(at);
        let of = list.get(file)?;
        self.whole(&of);
        Ok(Some(of))
    }

    /// It couldn't be written, or read here: it has to come once more.
    pub fn not_written(&mut self, piece: &Piece) {
        if self.pieces.is_written(piece) {
            self.pieces.put(piece.at, Where::Todo);
        }
    }

    /// The other side has something else there than what it said. How often that was so with this
    /// file.
    pub fn is_wrong(&mut self, piece: &Piece, list: &List) -> Result<u32> {
        self.unseek(&Self::around(piece.at, &list.at(piece.at)?), list);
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
            // Before it's opened again, if it was closed.
            let volume = o.volume();
            let to = o.staged(file, folder, &self.staging);
            let whole = self.ready.contains(&file) && finished;
            let of = Unsafe {
                file,
                to,
                pieces: o.fresh.clone(),
                again: o.again.into(),
                volume,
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
    pub fn kept(&mut self, all: impl IntoIterator<Item = Kept>, list: &List) -> Result<Secured> {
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
            let lost: Fresh = match k.how {
                Ok(bad) => {
                    let safe = open.fresh.drain(..k.count.min(open.fresh.len()));
                    let (bad, safe): (Fresh, Fresh) = safe.partition(|s| bad.contains(&s.at));
                    for s in safe.iter() {
                        self.got.safe.insert(of.part(s.at, s.len));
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
                        Fresh::default()
                    }
                }
            };
            if !lost.is_empty() {
                out.lost = true;
                self.lose(&of, &lost, list);
            }
            let safe = self.open.get(&k.file).is_some_and(|o| o.fresh.is_empty());
            if safe && self.ready.contains(&k.file) {
                out.whole.push(k.file);
            }
        }
        Ok(out)
    }

    /// These parts of a file aren't there after all.
    fn lose(&mut self, of: &Listed, which: &Fresh, list: &List) {
        for s in which.iter() {
            let r = of.part(s.at, s.len);
            self.unseek(&Self::around(r.start, of), list);
            self.here.remove(r.clone());
            self.got.safe.remove(r);
            self.changed = true;
        }
        self.ready.remove(&of.index);
        if let Some(open) = self.open.get_mut(&of.index) {
            open.lost += 1;
        }
    }

    /// Nothing that's here of these files is there.
    pub fn lose_files(&mut self, files: Range<u64>, list: &List) -> Result<()> {
        let bytes = list.span(files.clone())?;
        self.unseek_all(files.clone(), list)?;
        self.here.remove(bytes.clone());
        self.got.safe.remove(bytes);
        self.changed = true;
        self.closes(&files);
        Ok(())
    }

    fn closes(&mut self, files: &Range<u64>) {
        let some = self.open.extract_if(files.clone(), |_, _| true);
        some.for_each(drop);
        self.ready.retain(|f| !files.contains(f));
    }

    /// Files that some of is here, without those that have their place: which, and how much of each
    /// there has to be at least.
    pub fn begun(&self, list: &List) -> Result<Begun> {
        let mut some = self.here.clone();
        for files in self.got.placed.iter().chain(self.got.left.iter()) {
            some.remove(list.span(files)?);
        }
        let mut out = Begun::default();
        let mut at = 0;
        while let Some(r) = some.next(at) {
            let of = list.at(r.start)?;
            at = r.end.min(of.bytes().end);
            let end = at - of.start;
            match out.last_mut().filter(|(last, _)| *last == of.index) {
                Some((_, most)) => *most = end,
                None => out.push((of.index, end)),
            }
        }
        // Those without anything in them can only be told by where they were going.
        for f in self.got.moving.keys() {
            if list.get(*f)?.entry.size == 0 {
                out.push((*f, 0));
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

/// Which part of a large file this byte is in.
fn window(at: u64, file: &Range<u64>) -> Range<u64> {
    let from = at - (at - file.start) % WINDOW;
    from..file.end.min(from + WINDOW)
}

/// The next part of a large file that isn't `sought` yet, and not all here. It is from now on.
fn next_window(sought: &mut Ranges, here: &Ranges, file: Range<u64>) -> Option<Range<u64>> {
    loop {
        let at = sought.next_missing(file.start);
        if at >= file.end {
            return None;
        }
        let window = window(at, &file);
        sought.insert(window.clone());
        if !here.has_all(window.clone()) {
            return Some(window);
        }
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

    /// With more files than stay open, those that are closed are made safe together with the others: one
    /// by one takes far longer.
    #[test]
    fn it_is_known_what_a_closed_file_is_on() {
        let dir = tempfile::tempdir().unwrap();
        // Not every system says so.
        let Some(volume) = Volume::of(dir.path()) else {
            return;
        };
        let (mut get, volume) = (Get::default(), Arc::new(volume));
        let closed = Open {
            fresh: Fresh::from_iter([Span {
                at: 0,
                len: 1,
                hash: [0; 32],
            }]),
            again: true,
            volume: Some(volume.clone()),
            ..Open::default()
        };
        get.open.insert(0, closed);
        let some = get.unsafe_ones((true, false), 0, dir.path());
        let on = some[0].volume.as_ref();
        assert!(on.is_some_and(|on| Arc::ptr_eq(on, &volume)));
    }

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

#[cfg(kani)]
pub(super) mod known {
    use super::*;
    use crate::engine::{
        ranges::{
            self,
            known::{self, has_byte, has_every, has_file},
        },
        whole::{anything, one},
    };

    /// Any there can be, with this piece if it's known.
    pub fn any(piece: Option<(Piece, Where)>) -> Get {
        let is = one().file;
        let other = kani::any_where(|other| *other != is);
        Get {
            got: Got {
                choice: Choice {
                    skip: known::any(),
                    high: known::any(),
                    low: known::any(),
                },
                safe: known::any(),
                placed: known::any(),
                left: known::any(),
                moving: Moving::of([maybe(|| (is, One(PathBuf::new()))), None, None]),
                names: BTreeMap::default(),
                tops: BTreeMap::default(),
            },
            here: known::any(),
            out: known::any(),
            sought: known::any(),
            windows: BTreeMap::of([maybe(|| (is, known::any())), None, None]),
            held: Held::default(),
            holds: known::any(),
            pieces: crate::engine::pieces::known::with(piece),
            all_sent: kani::any(),
            open: BTreeMap::of([maybe(|| (is, open())), maybe(|| (other, open())), None]),
            ready: BTreeSet::of([maybe(|| is), None, None]),
            changed: kani::any(),
            staging: Arc::any(),
        }
    }

    pub fn maybe<T>(some: impl FnOnce() -> T) -> Option<T> {
        match kani::any() {
            true => Some(some()),
            false => None,
        }
    }

    pub fn span() -> Span {
        Span {
            at: kani::any_where(|at| *at < 1 << 60),
            ..anything()
        }
    }

    pub fn open() -> Open {
        let start = kani::any_where(|at| *at < 1 << 60);
        Open {
            bytes: start..kani::any_where(|end| start <= *end),
            old: kani::any(),
            handle: maybe(Arc::any),
            fresh: Fresh::one(maybe(span)),
            came: kani::any_where(|n| *n < 1 << 60),
            again: kani::any(),
            volume: None,
            lost: kani::any_where(|n| *n < 1 << 30),
            wrong: kani::any_where(|n| *n < 1 << 30),
            since: None,
        }
    }

    /// In place of [`Open::staged`]: nothing is written.
    pub fn staged(it: &mut Open, _: u64, _: &Path, _: &Arc<Staging>) -> Arc<Staged> {
        it.handle.get_or_insert_with(Arc::any).clone()
    }

    /// What's proven of [`Get::next_files`].
    pub fn next_files(it: &Get, files: u64) -> Option<Range<u64>> {
        let is = is_out(it);
        if kani::any() {
            kani::assume(is);
            return None;
        }
        let r: Range<u64> = kani::any()..kani::any();
        kani::assume(r.start < r.end && r.end <= files);
        kani::assume(!is || !ranges::known::is_in(one().file, &r));
        Some(r)
    }

    /// Nothing has to be asked about it now.
    fn is_out(it: &Get) -> bool {
        let Got { placed, left, .. } = &it.got;
        let out = has_file(placed) || has_file(left) || has_file(&it.got.choice.skip);
        out || has_file(&it.sought) || has_file(&it.holds)
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(
        crate::engine::ranges::first_in_none,
        crate::engine::ranges::known::first_in_none
    )]
    fn the_next_files_are_wanted() {
        crate::engine::whole::any_one();
        let it = std::mem::ManuallyDrop::new(any(None));
        let its = is_out(&it);
        match it.next_files(one().files) {
            None => assert!(its, "one that's wanted is passed over"),
            Some(r) => {
                assert!(r.start < r.end && r.end <= one().files);
                assert!(!its || !ranges::known::is_in(one().file, &r));
            }
        }
    }

    /// What [`super::next_window`] may give, and what counts as asked about after it.
    pub fn may_ask_next(
        (was, here, file): (&Ranges, &Ranges, &Range<u64>),
        (new, next): (&Ranges, &Option<Range<u64>>),
    ) -> bool {
        use known::{is_in, may_have, may_have_all};
        let is_new = |at: u64| next.as_ref().is_some_and(|next| is_in(at, next));
        // What was passed over is here.
        let passed = |at: u64, was: bool, here: bool, new: bool| {
            let is = was || is_new(at);
            new == is || new && here && is_in(at, file)
        };
        let of = one();
        let some = passed(of.byte, has_byte(was), has_byte(here), has_byte(new))
            && passed(of.file, has_file(was), has_file(here), has_file(new))
            && (!has_every(was) || has_every(new));
        some && match next {
            None => may_have_all(new, file, true),
            Some(next) => {
                is_in(next.start, file)
                    && *next == window(next.start, file)
                    && may_have_all(new, next, true)
                    && may_have_all(was, next, false)
                    && may_have_all(here, next, false)
                    && may_have(new, next.start, true)
            }
        }
    }

    pub fn next_window(sought: &mut Ranges, here: &Ranges, file: Range<u64>) -> Option<Range<u64>> {
        let new = known::any();
        let next = maybe(|| kani::any()..kani::any());
        kani::assume(may_ask_next((sought, here, &file), (&new, &next)));
        *sought = new;
        next
    }

    /// How many there are is only shown.
    pub fn count(_: &Get) -> u64 {
        kani::any()
    }

    pub fn wanted(_: &Get, _: (u64, u64)) -> Wanted {
        kani::any()
    }

    /// Whether it's still to be asked what this byte belongs to. Or any of the file.
    pub fn is_unsought(it: &Get) -> (bool, bool) {
        let some = it.windows.get(&one().file).is_some_and(has_byte);
        let any = !has_file(&it.sought);
        (any && !some, any)
    }

    /// Nothing is said of the file.
    pub fn is_unknown(it: &Get) -> bool {
        let (file, got) = (&one().file, &it.got);
        let bytes = [&it.here, &got.safe].map(|set| has_byte(set) || has_every(set));
        let files = has_file(&it.sought) || has_file(&it.holds);
        let files = files || has_file(&got.placed) || has_file(&got.left);
        let open = it.open.contains_key(file) || it.ready.contains(file);
        let some = open || it.windows.contains_key(file) || got.moving.contains_key(file);
        let some = some || crate::engine::pieces::known::its(&it.pieces).is_some();
        !some && bytes == [false; 2] && !files
    }

    /// Only of a large one it's noted which parts of it were asked about.
    pub fn is_by_parts(it: &Get) -> bool {
        let Range { start, end } = one().bytes;
        !it.windows.contains_key(&one().file) || end - start > WINDOW && !has_file(&it.sought)
    }

    pub fn is_wanted(it: &Get) -> bool {
        let Got { placed, left, .. } = &it.got;
        ![&it.got.choice.skip, placed, left]
            .into_iter()
            .any(has_file)
    }

    /// Whether the file has its place, and whether it goes on without it.
    pub fn is_done(it: &Get) -> (bool, bool) {
        (has_file(&it.got.placed), has_file(&it.got.left))
    }

    /// Whether some of the file is to be made safe, and none of that goes over the end of the part
    /// it was asked with.
    pub fn is_fresh(it: &Get) -> (bool, bool) {
        let part = window_of(one().byte);
        let within = |s: &Span| {
            let at = one().bytes.start + s.at;
            let its = at..at + u64::from(s.len);
            !its.contains(&one().byte) || part.start <= its.start && its.end <= part.end
        };
        let of = |of: Option<&(u64, Open)>| match of {
            Some((file, open)) if *file == one().file => {
                let [a, b, c] = open.fresh.each();
                let is = |s: &Option<Span>| s.as_ref().is_none_or(within);
                let some = a.is_some() | b.is_some() | c.is_some();
                (some, is(a) & is(b) & is(c))
            }
            _ => (false, true),
        };
        let [a, b, c] = it.open.each();
        let (a, b, c) = (of(a), of(b), of(c));
        (a.0 | b.0 | c.0, a.1 & b.1 & c.1)
    }

    /// Whether some of the file is here, if so where all of it belongs, and whether the byte is to be
    /// made safe.
    pub fn is_open(it: &Get) -> (bool, bool, bool) {
        let its = |s: &Span| {
            let at = one().bytes.start + s.at;
            (at..at + u64::from(s.len)).contains(&one().byte)
        };
        let of = |of: Option<&(u64, Open)>| match of {
            Some((file, open)) if *file == one().file => {
                let [a, b, c] = open.fresh.each();
                let is = |s: &Option<Span>| s.as_ref().is_some_and(its);
                (true, open.bytes == one().bytes, is(a) | is(b) | is(c))
            }
            _ => (false, false, false),
        };
        let [a, b, c] = it.open.each();
        let (a, b, c) = (of(a), of(b), of(c));
        (a.0 | b.0 | c.0, a.1 | b.1 | c.1, a.2 | b.2 | c.2)
    }

    pub fn is_held(it: &Get) -> bool {
        has_file(&it.holds)
    }

    /// Whether it's written to that now.
    pub fn is_to(it: &Get, to: &Arc<Staged>) -> bool {
        let handle = it
            .open
            .get(&one().file)
            .and_then(|open| open.handle.as_ref());
        handle.is_some_and(|handle| Arc::ptr_eq(handle, to))
    }

    /// What of the file is to be made safe first, how many parts, and how often some was lost.
    pub fn unsafe_parts(it: &Get) -> Option<(Option<Span>, usize, u32)> {
        let open = it.open.get(&one().file)?;
        Some((open.fresh.first().cloned(), open.fresh.len(), open.lost))
    }

    /// These are, if it's open.
    pub fn has_two(it: &mut Get, both: [Span; 2]) {
        if let Some(open) = it.open.get_mut(&one().file) {
            open.fresh = both.into_iter().collect();
        }
    }

    /// Whether all of the file is saved.
    pub fn is_safe(it: &Get) -> bool {
        one().bytes.is_empty() || has_every(&it.got.safe)
    }

    /// Whether the byte is here, and all of its file.
    pub fn is_here(it: &Get) -> (bool, bool) {
        let empty = one().bytes.is_empty();
        (has_byte(&it.here), empty || has_every(&it.here))
    }

    pub fn window_of(at: u64) -> Range<u64> {
        let bytes = one().bytes.clone();
        match bytes.end - bytes.start > WINDOW {
            true => window(at, &bytes),
            false => bytes,
        }
    }
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Whatever was asked about before: what's asked about next, and what counts as asked about after
    /// that, is what [`known::may_ask_next`] allows.
    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_asked_about_next_is_known() {
        use crate::engine::{ranges::known::of, whole::any_one};
        any_one();
        let up_to = |most: u64| kani::any_where(move |n| *n <= most);
        let some = || Ranges::from(up_to(4 * WINDOW)..up_to(4 * WINDOW));
        let (mut sought, here) = (some(), some());
        let start = up_to(WINDOW);
        let file = start..start + 1 + up_to(2 * WINDOW - 1);
        let was = of(&sought);
        let next = next_window(&mut sought, &here, file.clone());
        let new = of(&sought);
        assert!(known::may_ask_next(
            (&was, &of(&here), &file),
            (&new, &next)
        ));
    }

    /// Whatever is here, also over the ends of files: it's known of each file how much of it there has
    /// to be. That's up to its last byte that's here. Those that are done are taken out before.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(List::at, crate::engine::list::known::at)]
    #[kani::stub(crate::engine::list::known::fails, crate::engine::whole::reads)]
    fn it_is_known_how_much_has_to_be_there() {
        use crate::engine::{
            list,
            whole::{any_small_one, one},
        };
        any_small_one();
        let of = one();
        kani::assume(of.all <= 2 && of.files <= 2);
        let here: Range<u64> = kani::any()..kani::any_where(|n| *n <= of.all);
        let mut it = std::mem::ManuallyDrop::new(Get::default());
        it.here = Ranges::from(here.clone());
        // Never dropped: an error in it could be anything.
        let begun = std::mem::ManuallyDrop::new(it.begun(&list::known::any()));
        let Ok(begun) = &*begun else {
            panic!("the list can be read")
        };
        let least = begun.iter().find(|(file, _)| *file == of.file);
        let least = least.map(|(_, least)| of.bytes.start + *least);
        let has = here.contains(&of.byte);
        assert!(!has || least.is_some_and(|least| of.byte < least));
        assert!(least.is_none_or(|least| least <= of.bytes.end));
        kani::cover!(
            has && here.contains(&of.bytes.end),
            "more than this one is here"
        );
        kani::cover!(has && here.start < of.bytes.start, "so are others");
    }

    /// Of a large file every part is asked about, but for those that are here, and none twice:
    /// whichever byte is looked at, and wherever it's cut off.
    #[kani::proof]
    #[kani::unwind(4)]
    fn no_part_of_a_file_is_passed_over() {
        // Files of up to two parts, wherever they begin.
        let up_to = |most: u64| kani::any_where(move |n| *n <= most);
        let start = up_to(WINDOW);
        let file = start..start + 1 + up_to(2 * WINDOW - 1);
        let here = Ranges::from(up_to(4 * WINDOW)..up_to(4 * WINDOW));
        let mut sought = Ranges::default();
        if kani::any() {
            let at = kani::any_where(|at| file.contains(at));
            sought.insert(window(at, &file));
        }
        let was = sought.clone();
        let at = kani::any_where(|at| file.contains(at));
        match next_window(&mut sought, &here, file.clone()) {
            Some(new) => {
                assert!(file.start <= new.start && new.start < new.end && new.end <= file.end);
                assert_eq!((new.start - file.start) % WINDOW, 0);
                assert!(new.end - new.start == WINDOW || new.end == file.end);
                assert!(!new.contains(&at) || !was.has(at) && sought.has(at));
                assert!(new.contains(&at) || sought.has(at) == was.has(at) || here.has(at));
            }
            None => assert!(was.has(at) || here.has(at)),
        }
    }
}

/// What's asked is what the other side takes.
#[cfg(kani)]
mod questions {
    use super::*;
    use crate::engine::{
        list::{self, known::may_start},
        whole::{any_one, one},
    };
    use std::mem::ManuallyDrop;

    /// The first file that's asked about.
    static mut FIRST: Range<u64> = 0..0;

    fn first() -> Range<u64> {
        unsafe { (*std::ptr::addr_of!(FIRST)).clone() }
    }

    fn get(l: &List, index: u64) -> Result<Listed> {
        let of = list::known::get(l, index)?;
        unsafe { FIRST = of.bytes() };
        Ok(of)
    }

    /// It's about any file, so it's about this one.
    fn at(_: &List, byte: u64) -> Result<Listed> {
        let Range { start, end } = one().bytes;
        kani::assume(start <= byte && byte < end);
        Ok(list::known::its(one().file, start..end))
    }

    /// From the first one on.
    fn span(_: &List, files: Range<u64>) -> Result<Range<u64>> {
        let end = kani::any_where(|end| may_start(files.end, *end) && first().end <= *end);
        kani::assume(files.end - files.start > 1 || end == first().end);
        Ok(first().start..end)
    }

    fn is_whole(_: &mut Get, _: &Listed) -> bool {
        kani::any()
    }

    /// Whatever the list is, and whatever was asked about before: what's asked about next is never
    /// more than the sender takes, and nothing that isn't wanted.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(Ranges::insert, crate::engine::ranges::known::insert)]
    #[kani::stub(Ranges::has_all, crate::engine::ranges::known::has_all)]
    #[kani::stub(Get::next_files, known::next_files)]
    #[kani::stub(crate::engine::get::next_window, known::next_window)]
    #[kani::stub(Get::whole, is_whole)]
    #[kani::stub(List::files, crate::engine::list::known::files)]
    #[kani::stub(List::bytes, crate::engine::list::known::bytes)]
    #[kani::stub(List::get, get)]
    #[kani::stub(List::at, at)]
    #[kani::stub(List::span, span)]
    #[kani::stub(List::some, crate::engine::list::known::some)]
    fn what_is_asked_about_fits() {
        any_one();
        let mut it = ManuallyDrop::new(known::any(None));
        let list = ManuallyDrop::new(list::known::any());
        let wanted = known::is_wanted(&it) && !known::is_held(&it);
        let Ok(Some(of)) = it.next_region(&list) else {
            return;
        };
        let its = of.files.contains(&one().file);
        assert!(of.fits() && (wanted || !its));
        kani::cover!(its, "it's asked about");
        kani::cover!(of.files.end - of.files.start == FILES, "many files");
        kani::cover!(of.bytes.end - of.bytes.start == WINDOW, "a lot");
    }
}
