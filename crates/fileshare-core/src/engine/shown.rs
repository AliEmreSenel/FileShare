//! What apps are told of transfers.

use super::{
    deal::Transfer,
    get::{Held, Lack},
    list::{List, Listed},
    ranges::Ranges,
    rules::Waits,
    *,
};
use crate::wire::Why;
use std::ops::Range;

/// Into how many cells a map is cut at most, and how many bytes one is at least.
const CELLS: u64 = 512;
const CELL: u64 = 64 << 10;

const REASONS: [(Waits, Reason); 6] = [
    (Waits::PAUSED, Reason::Paused),
    (Waits::PLACE, Reason::Place),
    (Waits::FULL, Reason::Full),
    (Waits::MODULE, Reason::Module),
    (Waits::FILES, Reason::Files),
    (Waits::METERED, Reason::Metered),
];

/// Why a file can't be had.
pub(super) fn why_not(path: &str, why: Why) -> String {
    match why {
        Why::Away => {
            format!("\"{path}\" isn't where it was: it was moved or deleted, or its drive is away.")
        }
        Why::Gone => format!("\"{path}\" isn't there any more. Pick it again to send it."),
        Why::Unreadable => format!("\"{path}\" can't be read."),
        Why::Changed => format!("\"{path}\" was changed after it was sent."),
        Why::Left => format!("\"{path}\" was left out."),
        Why::Unsaved => format!("\"{path}\" can't be saved."),
    }
}

/// What the other side waits for: they said no more than that.
fn theirs(reason: Reason, sends: bool) -> &'static str {
    match reason {
        Reason::Paused => "The other side paused it.",
        Reason::Place => "The other device can't use the folder it's saved in right now.",
        Reason::Full => "There isn't enough free space on the other device.",
        Reason::Module => "A module is missing on the other device, or doesn't work.",
        Reason::Files | Reason::Changed if sends => "They have all other files.",
        Reason::Files | Reason::Changed => "The other device can't read what it sends right now.",
        Reason::Metered => "The other device waits for a network that isn't metered.",
    }
}

fn ours(reason: Reason) -> &'static str {
    match reason {
        Reason::Paused => "Paused.",
        Reason::Metered => "Waits for a network that isn't metered.",
        Reason::Place => "It can't be saved right now.",
        Reason::Full => "There isn't enough free space.",
        Reason::Files | Reason::Changed => "Some files can't be had right now.",
        Reason::Module => "A module is missing, or doesn't work.",
    }
}

impl Transfer {
    fn waits(&self) -> Vec<Wait> {
        if !self.is_open() {
            return Vec::new();
        }
        let deal = &self.rec.deal;
        let of = |waits: Waits| {
            REASONS
                .into_iter()
                .filter(move |(flag, _)| waits.has(*flag))
        };
        let mut why = self.rec.why.clone();
        let mine = of(deal.mine.waits).map(|(_, reason)| {
            // There's one text: it's about what was found last, and not about these.
            let known = !matches!(reason, Reason::Paused | Reason::Metered);
            let text = known.then(|| why.take()).flatten();
            Wait {
                mine: true,
                reason,
                text: text.unwrap_or_else(|| ours(reason).into()),
            }
        });
        let mut all: Vec<_> = mine.collect();
        let held = self.why_not_sent();
        all.extend(of(deal.theirs.waits).map(|(_, reason)| {
            let its = held.clone().filter(|_| reason == Reason::Files);
            let changed = its.is_some() && !self.changed().is_empty();
            Wait {
                // These files are here.
                mine: its.is_some(),
                reason: if changed { Reason::Changed } else { reason },
                text: its.unwrap_or_else(|| theirs(reason, self.sends()).into()),
            }
        }));
        all
    }

    /// Sender: what's wrong with those that they still want. Those that were changed come first, as
    /// their user is asked about them.
    fn why_not_sent(&self) -> Option<String> {
        let is = |why: &Why| *why == Why::Changed;
        let mut all: Vec<_> = self.give.held.iter().collect();
        all.sort_by_key(|(_, (_, why, _))| !is(why));
        let (from, (_, why, what)) = all.first()?;
        let first = what.clone().or_else(|| {
            let of = self.list.as_ref()?.get(**from).ok()?;
            Some(why_not(&of.entry.path, *why))
        })?;
        let changed = is(why);
        let (same, other): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|(_, (_, why, _))| is(why) == changed);
        let sum = |some: Vec<(&u64, &(u64, Why, Option<String>))>| -> u64 {
            some.iter().map(|(from, (to, ..))| to - *from).sum()
        };
        let more = |n: u64, what: &str| match n {
            0 => String::new(),
            n => format!(" {what} {n} more."),
        };
        let (same, other) = (
            more(sum(same) - 1, "The same goes for"),
            more(sum(other), "Something else is wrong with"),
        );
        Some(format!("{first}{same}{other}"))
    }

    /// Its list, also if it's over: then it's `opened`.
    fn listed<'a>(&'a self, store: &FsStore, opened: &'a mut Option<List>) -> Option<&'a List> {
        if self.list.is_none() && self.rec.files > 0 {
            let files = self.rec.listed.then_some(self.rec.files);
            *opened = List::open(store.list(&self.rec.id), files).ok();
        }
        self.list.as_ref().or(opened.as_ref())
    }

    /// Bytes that the receiver has.
    fn there(&self) -> &Ranges {
        match self.sends() {
            true => &self.give.acked,
            false => &self.get.here,
        }
    }

    fn bytes_of(&self, bytes: Range<u64>) -> u64 {
        match self.rec.deal.end() == Some(rules::End::Complete) {
            true => bytes.end - bytes.start,
            false => self.there().count_in(bytes),
        }
    }

    /// The files that don't come, and those that can't be had right now.
    fn not_had(&self) -> (&Ranges, &Held) {
        match self.sends() {
            true => (&self.rec.left, &self.give.held),
            false => (&self.get.got.left, &self.get.held),
        }
    }

    fn missing(&self, files: &Range<u64>) -> u64 {
        let (left, held) = self.not_had();
        let before = held.range(..files.start).next_back().into_iter();
        let held = before.chain(held.range(files.clone()));
        let within = |(from, (to, ..)): (&u64, &Lack)| {
            let to = *to.min(&files.end);
            to.saturating_sub(*from.max(&files.start))
        };
        let now = held.filter(|_| self.is_open()).map(within);
        left.count_in(files.clone()) + now.sum::<u64>()
    }

    /// `folder`: what it's received in, or would be.
    fn file(&self, of: &Listed, folder: &Path) -> FileSummary {
        let (index, got) = (of.index, &self.get.got);
        let (path, size) = (&of.entry.path, of.entry.size);
        let (left, held) = self.not_had();
        let held = held.range(..=index).next_back();
        let held = held.filter(|(_, (to, ..))| index < *to && self.is_open());
        let waits = held.map(|(_, (_, why, what))| {
            let what = what.clone();
            what.unwrap_or_else(|| why_not(path, *why))
        });
        let failed = left.has(index).then(|| why_not(path, Why::Left));
        let skip = got.choice.skip.has(index);
        let done = match self.sends() {
            // Of an empty one there's nothing to say.
            true => {
                let takes = self.rec.deal.theirs.says == rules::Says::Takes;
                takes && self.bytes_of(of.bytes()) == size || !self.is_open()
            }
            false => got.placed.has(index),
        };
        let complete = done
            && failed.is_none()
            && (!self.sends()
                || self.is_open()
                || self.rec.deal.end() == Some(rules::End::Complete));
        let bytes_done = match () {
            _ if skip || failed.is_some() => 0,
            _ if complete => size,
            _ => self.bytes_of(of.bytes()),
        };
        FileSummary {
            index,
            path: path.clone(),
            size,
            mtime: of.entry.mtime,
            bytes_done,
            destination: match self.sends() {
                true => self.source_of(path),
                false => take::place_of(folder, got, of),
            },
            complete,
            failed,
            waits: waits.filter(|_| !complete && !skip),
            priority: got.choice.of(index..index + 1).unwrap_or_default(),
        }
    }

    fn counts(&self) -> FileCounts {
        let wanted = self.wanted();
        FileCounts {
            files: wanted.files,
            done: self.done().0,
            without: wanted.without,
        }
    }

    pub fn map(&self, store: &FsStore) -> TransferMap {
        let swarm = self.swarm.as_ref();
        let mut m = TransferMap {
            from_others: swarm.map_or(0, |s| s.got),
            to_others: swarm.map_or(0, |s| s.given),
            wire_bytes: self.wire_bytes,
            raw_bytes: self.raw_bytes,
            dedup_bytes: self.copied.count(),
            ..TransferMap::default()
        };
        let mut opened = None;
        let Some(list) = self.listed(store, &mut opened) else {
            return m;
        };
        // What's wanted, end to end.
        let got = &self.get.got;
        let mut wanted = Ranges::default();
        wanted.insert(0..list.bytes());
        let not = got.choice.skip.iter().chain(got.left.iter());
        for files in not.chain(self.rec.left.iter()) {
            if let Ok(bytes) = list.span(files) {
                wanted.remove(bytes);
            }
        }
        let total = wanted.count();
        m.total_bytes = total;
        if list.files() <= CELLS {
            let mut offset = 0;
            for of in list.some(0..list.files(), usize::MAX).unwrap_or_default() {
                let size = of.entry.size;
                let is = !got.choice.skip.has(of.index)
                    && !got.left.has(of.index)
                    && !self.rec.left.has(of.index);
                if is {
                    let index = of.index;
                    m.files.push(FileSpan {
                        index,
                        offset,
                        size,
                    });
                    offset += size;
                }
            }
        }
        let n = total.div_ceil(CELL).min(CELLS);
        let coming = self.inflight.iter().map(|(at, of)| *at..*at + of.len);
        let coming: Ranges = coming.collect();
        let mut held = Ranges::default();
        let from = if self.sends() {
            &self.give.held
        } else {
            &self.get.held
        };
        for (from, (to, ..)) in from.iter().filter(|_| self.is_open()) {
            if let Ok(bytes) = list.span(*from..*to) {
                held.insert(bytes);
            }
        }
        let mut rest = wanted.iter();
        let mut now = 0..0;
        for cell in 0..n {
            // Which part of the total it is.
            let start = |cell: u64| (u128::from(cell) * u128::from(total) / u128::from(n)) as u64;
            let size = start(cell + 1) - start(cell);
            let (mut left, mut have, mut flags) = (size, 0, 0);
            while left > 0 {
                if now.is_empty() {
                    let Some(next) = rest.next() else { break };
                    now = next;
                }
                let some = now.start..now.end.min(now.start + left);
                (now.start, left) = (some.end, left - (some.end - some.start));
                have += self.bytes_of(some.clone());
                let any = |all: &Ranges| all.next(some.start).is_some_and(|r| r.start < some.end);
                if any(&coming) {
                    flags |= MAP_IN_FLIGHT;
                }
                if any(&self.copied) {
                    flags |= MAP_DEDUP;
                }
                if any(&held) {
                    flags |= MAP_FAILED;
                }
                if self.sends() && self.give.sent.count_in(some.clone()) > self.bytes_of(some) {
                    flags |= MAP_SENT;
                }
            }
            m.done
                .push((have * 255).checked_div(size).unwrap_or(0) as u8);
            m.flags.push(flags);
        }
        m
    }
}

impl Node {
    /// All of them, the newest first.
    pub fn transfers(&self) -> Vec<TransferSummary> {
        let st = self.inner.st.lock().unwrap();
        let all = st.transfers.keys();
        let mut all: Vec<_> = all.filter_map(|id| self.summary(&st, id)).collect();
        all.sort_by_key(|s| std::cmp::Reverse(s.created_at));
        all
    }

    pub fn transfer(&self, id: &TransferId) -> Option<TransferSummary> {
        self.summary(&self.inner.st.lock().unwrap(), id)
    }

    /// Some of its files: up to `most`, from this one on.
    pub fn files(&self, id: &TransferId, from: u64, most: usize) -> Result<Vec<FileSummary>> {
        self.of_list(id, |t, list, dest| {
            let files = list.some(from..list.files(), most)?;
            Ok(files.iter().map(|of| t.file(of, dest)).collect())
        })
    }

    /// What's directly in one of its folders, `most` at a time: first from 0 on, then from where
    /// the last answer ended.
    pub fn browse(
        &self,
        id: &TransferId,
        folder: &str,
        from: u64,
        most: usize,
    ) -> Result<Vec<Item>> {
        self.of_list(id, |t, list, dest| {
            let choice = &t.get.got.choice;
            let item = |child: list::Child| {
                let file = match child.folder {
                    true => None,
                    false => Some(t.file(&list.get(child.files.start)?, dest)),
                };
                let done = match &file {
                    Some(file) => file.bytes_done,
                    None => t.bytes_of(child.bytes.clone()),
                };
                Ok(Item {
                    name: child.name,
                    from: child.files.start,
                    files: child.files.end - child.files.start,
                    missing: t.missing(&child.files),
                    priority: choice.of(child.files),
                    size: child.bytes.end - child.bytes.start,
                    bytes_done: done,
                    file,
                })
            };
            list.browse(folder, from, most)?
                .into_iter()
                .map(item)
                .collect()
        })
    }

    /// The transfer a file at this place came with: the last one, if it was moved away since.
    pub fn brought(&self, path: &Path) -> Option<TransferSummary> {
        let st = self.inner.st.lock().unwrap();
        let there = st.transfers.values().filter(|t| {
            let within = |dest: &PathBuf| path.starts_with(dest);
            let its = !t.sends() && !t.rec.removed && t.rec.dest.as_ref().is_some_and(within);
            let mut opened = None;
            its && (t.listed(&self.inner.store, &mut opened)).is_some_and(|l| t.put(l, path))
        });
        let last = there.max_by_key(|t| t.rec.created_at)?;
        self.summary(&st, &last.rec.id)
    }

    /// The files and folders that were picked for all that's sent. But for what's complete, it's
    /// still read, or may be again.
    pub fn all_picked(&self) -> Vec<PathBuf> {
        let st = self.inner.st.lock().unwrap();
        let sends = |t: &&Transfer| t.sends() && !t.rec.removed && t.status() != Status::Completed;
        let all = st.transfers.values().filter(sends);
        all.flat_map(|t| t.rec.paths.clone()).collect()
    }

    fn of_list<R>(
        &self,
        id: &TransferId,
        what: impl FnOnce(&Transfer, &List, &Path) -> Result<R>,
    ) -> Result<R> {
        let st = self.inner.st.lock().unwrap();
        let t = st.transfers.get(id).filter(|t| !t.rec.removed);
        let t = t.ok_or_else(no_transfer)?;
        let mut opened = None;
        let list = t.listed(&self.inner.store, &mut opened);
        what(t, list.ok_or_else(no_transfer)?, &self.dest_of(&st, &t.rec))
    }

    pub fn transfer_map(&self, id: &TransferId) -> Option<TransferMap> {
        let st = self.inner.st.lock().unwrap();
        let t = st.transfers.get(id).filter(|t| !t.rec.removed)?;
        Some(t.map(&self.inner.store))
    }

    pub(super) fn emit_progress(&self, id: TransferId, now: Option<(u64, u64)>) {
        if let Some((bytes_done, bytes_total)) = now {
            self.emit(Event::Progress {
                id,
                bytes_done,
                bytes_total,
            });
        }
    }

    pub(super) fn emit_offer(&self, st: &State, id: &TransferId) {
        if let Some(transfer) = self.summary(st, id) {
            self.emit(Event::OfferReceived { transfer });
        }
    }

    /// While it can't change, so that what's told is in the order it was: a
    /// transfer that's gone doesn't come back.
    pub(super) fn emit_update(&self, id: &TransferId) {
        let st = self.inner.st.lock().unwrap();
        if let Some(transfer) = self.summary(&st, id) {
            self.emit(Event::TransferUpdated { transfer });
        }
    }

    /// Where what comes in goes: where it was told to, or what's from this
    /// device does, or everything.
    pub(super) fn dest_of(&self, st: &State, rec: &Record) -> PathBuf {
        let peer = || st.peers.get(&rec.peer)?.dest_dir.clone();
        rec.dest.clone().or_else(peer).unwrap_or_else(|| {
            let all = self.download_dir();
            match self.inner.cfg.folder_each {
                true => all.join(rec.id.to_string()),
                false => all,
            }
        })
    }

    fn summary(&self, st: &State, id: &TransferId) -> Option<TransferSummary> {
        let t = st.transfers.get(id).filter(|t| !t.rec.removed)?;
        let rec = &t.rec;
        let peer = st.peers.get(&rec.peer);
        let dest = self.dest_of(st, rec);
        let mut start = 0;
        let first = rec.first.iter().zip(0..).map(|(entry, index)| {
            let of = Listed {
                index,
                start,
                entry: entry.clone(),
            };
            start = of.bytes().end;
            t.file(&of, &dest)
        });
        let first = first.collect();
        let found = &t.give.listing;
        let listing = (t.sends() && !rec.listed && t.is_open()).then(|| FileCounts {
            files: found.files.load(Ordering::Relaxed),
            ..FileCounts::default()
        });
        Some(TransferSummary {
            id: rec.id,
            as_of: events::now(),
            role: t.role(),
            peer: rec.peer,
            peer_name: st.names.shown(&rec.peer),
            peer_fingerprint: rec.peer.fingerprint(),
            peer_verified: peer.is_some_and(|p| p.verified),
            stranger: peer.is_none_or(PeerEntry::is_stranger),
            sas: PeerId::sas(&self.peer_id(), &rec.peer),
            status: t.status(),
            waits: t.waits(),
            message: rec.note.as_deref().map(manifest::shown_text),
            files: first,
            counts: t.counts(),
            bytes_total: match listing {
                Some(_) => found.bytes.load(Ordering::Relaxed),
                None => t.wanted().bytes,
            },
            bytes_done: t.done().1,
            dest_dir: (!t.sends()).then_some(dest),
            paths: st
                .sessions(&rec.peer)
                .iter()
                .map(|s| s.info.clone())
                .collect(),
            created_at: rec.created_at,
            allow_metered: rec.allow_metered,
            rate_limit: rec.rate_limit,
            listing,
            unheard: t.is_unheard(),
            refused: st.refused.get(&rec.peer).filter(|_| t.is_open()).cloned(),
            version: st.version_of(&rec.peer).filter(|_| t.is_open()),
            shared: t.sent_together(),
        })
    }
}
