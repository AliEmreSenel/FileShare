//! Sending: lists what was picked, says what files are made of, and reads what's asked for. Which
//! of it the other side has is up to them to know.

#[cfg(kani)]
use super::small::{BTreeSet, HashMap};
use super::{
    asked::{Asked, ServeReq, What},
    change::{Changer, SourceFile},
    deal::{first_of, Transfer},
    fsio,
    get::Held,
    list::{List, Listed},
    ranges::Ranges,
    rules::{Deal, Waits, Wanted},
    walk::{self, Walk},
    *,
};
use crate::{
    store::{path::One, Record},
    wire::{At, Not, Region, Why, MAX_RANGES},
};
use std::{
    io::{self, ErrorKind},
    ops::Range,
    sync::OnceLock,
    time::SystemTime,
};

/// Whoever sends something hears of what's wrong with it at once, if it's known so soon.
const AT_ONCE: Duration = Duration::from_secs(2);
/// Of a file that's longer than this a few blocks are compressed, to see whether that's worth it.
/// Shorter ones just are.
const LONG: u64 = 1 << 20;
const BLOCK: u64 = 64 << 10;
const BLOCKS: u64 = 4;
/// So many files that can't be read are looked for at a time.
const LOOKS: usize = 256;

/// What a sender knows of a transfer as long as it runs.
#[derive(Default)]
pub(super) struct Give {
    /// How many files and bytes they have, and which bytes that is.
    pub got: (u64, u64),
    pub acked: Ranges,
    /// Bytes that went out.
    pub sent: Ranges,
    /// Files that can't be read right now.
    pub held: Held,
    /// Where looking for those got to.
    looked: u64,
    /// Long files, from the first that's read of them on.
    seen: HashMap<u64, Seen>,
    pub listing: Arc<Listing>,
}

/// What files are made of that several are sent at once: they all ask about the same, and at about
/// the same time. Nothing if some of them couldn't be read.
#[derive(Default)]
pub(super) struct Known(
    HashMap<Same, Arc<OnceLock<Option<cdc::Cuts>>>>,
    VecDeque<Same>,
);

type Same = (TransferId, Region);
/// So many of those are known.
const KNOWN: usize = 256;

impl Known {
    fn of(&mut self, it: Same) -> Arc<OnceLock<Option<cdc::Cuts>>> {
        if !self.0.contains_key(&it) {
            self.1.push_back(it.clone());
            if self.1.len() > KNOWN {
                self.1.pop_front().map(|old| self.0.remove(&old));
            }
        }
        self.0.entry(it).or_default().clone()
    }

    pub fn forget(&mut self, id: &TransferId) {
        self.0.retain(|(of, _), _| of != id);
        self.1.retain(|(of, _)| of != id);
    }
}

/// How many files were found so far.
#[derive(Debug, Default)]
pub(super) struct Listing {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    stops: AtomicBool,
}

#[derive(Clone, Copy)]
struct Seen {
    /// When it was changed the last time, finer than in the list.
    changed: Option<SystemTime>,
    /// Whether it gets smaller, once that was tried.
    worth: Option<bool>,
}

/// What was asked for, and what goes out for it.
#[derive(Default)]
pub(super) struct Served {
    pub said: Vec<Msg>,
    /// With their size on the wire.
    pub pieces: Option<(Msg, u64)>,
}

/// A file to send, and where it is. None if it goes on without it.
#[derive(Clone)]
struct Source {
    of: Listed,
    at: Option<PathBuf>,
    seen: Option<Seen>,
}

/// Those that were asked for: what goes out, and what doesn't.
#[derive(Default)]
pub(super) struct Pieces {
    pub what: Vec<At>,
    /// One after the other.
    pub data: Vec<u8>,
    /// Some of it doesn't get smaller.
    unfit: bool,
    /// The last one's file.
    name: String,
    good: Vec<(u64, Option<Seen>)>,
    lost: Vec<At>,
    left: Vec<Not>,
    bad: Vec<(Source, io::Error)>,
}

/// What was read of a source. None if it goes on without it.
type Read<T> = Option<io::Result<T>>;

impl Pieces {
    /// One more, if it could be read.
    pub fn comes(&mut self, at: At, read: Option<Vec<u8>>) {
        match read {
            Some(read) => {
                self.what.push(at);
                self.data.extend(read);
            }
            None => self.lost.push(at),
        }
    }

    /// The same of a file here. `said`: see [`Not::said`].
    fn add(&mut self, at: At, of: Option<Source>, read: Read<(Vec<u8>, Option<Seen>)>, said: u64) {
        let mut data = None;
        match (of, read) {
            (Some(s), Some(Ok((some, seen)))) => {
                data = Some(some);
                self.unfit |= seen.is_some_and(|seen| seen.worth == Some(false));
                self.good.push((s.of.index, seen));
                self.name = s.of.entry.path;
            }
            (Some(s), Some(Err(e))) => self.bad.push((s, e)),
            (Some(s), None) => {
                let its = s.of.index..s.of.index + 1;
                note(&mut self.left, its, (Why::Left, said));
            }
            (None, _) => {}
        }
        self.comes(at, data);
    }

    /// What's said of them. Without what they were `packed` to, nothing goes out.
    pub fn served(self, id: TransferId, packed: Option<(Vec<u8>, Vec<String>)>) -> Served {
        let mut out = Served::default();
        let mut without = |what: Vec<At>, not| {
            if !what.is_empty() {
                out.said.push(Msg::Without { id, what, not });
            }
        };
        without(self.lost, self.left);
        let what = self.what;
        match packed {
            None => without(what, Vec::new()),
            Some((data, by)) => {
                let wire = data.len() as u64;
                out.pieces = Some((Msg::Pieces { id, what, by, data }, wire));
            }
        }
        out
    }
}

/// What some files are made of, one after the other, and what's wrong with the others.
#[derive(Default)]
struct Made {
    good: Vec<(u64, cdc::Cuts, Option<Seen>)>,
    not: Vec<Not>,
    bad: Vec<(Source, io::Error)>,
}

impl Made {
    /// One more.
    fn add(&mut self, s: Source, read: Read<(cdc::Cuts, Option<Seen>)>, said: u64) {
        let file = s.of.index;
        match read {
            Some(Ok((cuts, seen))) => self.good.push((file, cuts, seen)),
            Some(Err(e)) => self.bad.push((s, e)),
            None => note(&mut self.not, file..file + 1, (Why::Left, said)),
        }
    }

    /// These are gone, maybe with all of a folder, and so with some that were just read.
    fn lose(&mut self, gone: Vec<(Range<u64>, Why)>, said: u64) {
        for (files, why) in gone {
            self.good.retain(|(file, ..)| !files.contains(file));
            note(&mut self.not, files, (why, said));
        }
    }

    fn said(self) -> (cdc::Cuts, Vec<Not>) {
        let mut cuts = Vec::new();
        for (_, some, _) in self.good {
            cuts.extend(some);
        }
        (cuts, self.not)
    }
}

/// What came of listing all files.
struct Found {
    list: List,
    passed: Option<String>,
    real: BTreeMap<String, One>,
    drives: Vec<PathBuf>,
    packs: Vec<String>,
    made: Option<PathBuf>,
    /// What it's called among those who are sent it too.
    common: Option<TransferId>,
}

fn stopped() -> Error {
    Error::Cancelled("it was stopped".into())
}

impl Give {
    /// Nobody waits for what's going on.
    pub fn stop(&self) {
        self.listing.stops.store(true, Ordering::Relaxed);
    }
}

impl Transfer {
    /// Go on without what can't be read.
    pub fn without_held(&mut self) {
        self.stale = true;
        if !self.rec.listed {
            self.rec.anyway = true;
            return;
        }
        for (from, (to, ..)) in std::mem::take(&mut self.give.held) {
            self.leave(from..to);
        }
    }

    fn leave(&mut self, files: Range<u64>) {
        self.give.held.remove(&files.start);
        self.rec.left.insert(files);
        self.stale = true;
    }

    /// These can't be read right now, whatever was wrong with some of them before.
    fn holds(&mut self, files: Range<u64>, why: Why, what: Option<String>) {
        if self.give.held.is_empty() {
            self.look_later();
        }
        let held = &mut self.give.held;
        while let Some((&from, &(to, ..))) = held.range(..files.end).next_back() {
            if to <= files.start {
                break;
            }
            held.remove(&from);
            // It's only some of them by now, and they don't know that of the others.
            if from < files.start || to > files.end {
                self.rec.deal.again();
            }
        }
        held.insert(files.start, (files.end, why, what));
    }

    /// What came of looking for some of those: whether they're there, and what's wrong with them if
    /// that's something else than before. Those are given back.
    fn looked_held(
        &mut self,
        some: Vec<Source>,
        there: Vec<(bool, Option<io::Error>)>,
    ) -> Vec<(Source, io::Error)> {
        self.looking = false;
        let mut other = Vec::new();
        for (s, (there, bad)) in some.into_iter().zip(there) {
            match bad {
                _ if there => self.is_back(s.of.index),
                Some(bad) => other.push((s, bad)),
                None => {}
            }
        }
        if !other.is_empty() {
            self.rec.deal.again();
        }
        if !self.give.held.is_empty() {
            self.look_later();
        }
        other
    }

    /// The files that are something else by now, and where they are.
    pub fn changed(&self) -> Vec<(u64, PathBuf)> {
        let Some(list) = self.list.as_ref().filter(|_| self.rec.listed) else {
            return Vec::new();
        };
        let all = self.give.held.iter();
        let changed = all.filter(|(_, (_, why, _))| *why == Why::Changed);
        let at = |f: &u64| Some((*f, self.source_of(&list.get(*f).ok()?.entry.path)?));
        changed.filter_map(|(f, _)| at(f)).collect()
    }

    /// Where one of its files is.
    pub fn source_of(&self, path: &str) -> Option<PathBuf> {
        walk::real(&self.rec.real, path)
    }

    /// Of a sender: what these files are, if it may send them.
    fn sources(&self, files: Vec<Listed>) -> Vec<Source> {
        let source = |of: Listed| Source {
            at: self
                .source_of(&of.entry.path)
                .filter(|_| !self.rec.left.has(of.index)),
            seen: self.give.seen.get(&of.index).copied(),
            of,
        };
        files.into_iter().map(source).collect()
    }

    /// Where a piece comes from, if they may have it now. It's in one file.
    fn may_give(&self, peer: &PeerId, (at, len): At) -> Result<Option<Source>> {
        let list = self.list.as_ref();
        let list = list.filter(|_| self.is_moving() && self.sends_to(peer));
        let Some(list) = list.filter(|list| at < list.bytes()) else {
            return Ok(None);
        };
        let of = list.at(at)?;
        let fits = at + u64::from(len) <= of.bytes().end;
        Ok(self.sources(vec![of]).pop().filter(|_| fits))
    }

    /// The files of a region, if they may have it now. And what it's called among those who are sent
    /// the same.
    #[allow(clippy::type_complexity)]
    fn region(
        &self,
        peer: &PeerId,
        of: &Region,
    ) -> Option<Result<(u64, Vec<Source>, Option<TransferId>)>> {
        let list = self.list.as_ref();
        let list = list.filter(|_| self.is_moving() && self.sends_to(peer))?;
        // If something couldn't be read, it's looked at.
        let common = self.rec.common.filter(|_| self.give.held.is_empty());
        let files = list.some(of.files.clone(), usize::MAX);
        Some(files.map(|files| (self.rec.deal.mine.n, self.sources(files), common)))
    }

    fn sends_to(&self, peer: &PeerId) -> bool {
        self.sends() && self.rec.peer == *peer && self.rec.listed
    }

    /// They have so many files and bytes by now, and these are new.
    fn got(&mut self, (files, bytes): (u64, u64), new: Vec<Range<u64>>) {
        self.give.got = (files.min(self.rec.files), bytes.min(self.rec.bytes));
        for r in new {
            let end = r.end.min(self.rec.bytes);
            self.give.acked.note(r.start..end);
        }
    }

    /// These go out, from these files: so much on the wire, and as they are in the files.
    fn gave(&mut self, what: &[At], good: Vec<(u64, Option<Seen>)>, (wire, raw): (u64, u64)) {
        for (at, len) in what {
            self.give.sent.note(*at..*at + u64::from(*len));
        }
        for (file, seen) in good {
            self.reads(file);
            self.give.seen.extend(seen.map(|seen| (file, seen)));
        }
        // Those that come next are known again soon.
        if self.give.seen.len() > 1024 {
            self.give.seen.clear();
        }
        self.wire_bytes += wire;
        self.raw_bytes += raw;
    }

    /// Some of this one was read.
    fn reads(&mut self, file: u64) {
        self.is_back(file);
        // Not before: some are there, and can't be read all the same.
        if self.give.held.is_empty() {
            self.looked = 0;
        }
    }

    /// This one is there. If it's one of those that weren't, they're to ask again.
    fn is_back(&mut self, file: u64) {
        let held = self.give.held.range(..=file).next_back();
        let held = held.filter(|(_, (to, ..))| file < *to);
        if let Some(from) = held.map(|(from, _)| *from) {
            self.give.held.remove(&from);
            self.rec.deal.again();
        }
    }
}

// ----- a new one -------------------------------------------------------------------

impl Node {
    /// Send files and folders to a device. Returns once it's known what's in them; all else goes on
    /// by itself, also after a restart.
    pub async fn send(
        &self,
        peer: PeerId,
        paths: Vec<PathBuf>,
        opts: SendOptions,
    ) -> Result<TransferId> {
        let id = self.new_send(peer, paths, opts).await?;
        match self.lists(id).await {
            Ok(()) => Ok(id),
            Err(e) => Err(self.not_begun(id, e)),
        }
    }

    /// The same, but it doesn't wait for long. If something is wrong that isn't known by then, the
    /// transfer says so.
    pub async fn start_send(
        &self,
        peer: PeerId,
        paths: Vec<PathBuf>,
        opts: SendOptions,
    ) -> Result<TransferId> {
        let id = self.new_send(peer, paths, opts).await?;
        let node = self.clone();
        let listing = tokio::spawn(async move { node.lists(id).await });
        match tokio::time::timeout(AT_ONCE, listing).await {
            Ok(Ok(Err(e))) => Err(self.not_begun(id, e)),
            _ => Ok(id),
        }
    }

    /// Send what one that's over has sent once more, in its place. Of one that isn't, the files that
    /// were changed since, as they are now: it goes on without those.
    pub async fn try_again(&self, id: TransferId) -> Result<TransferId> {
        let of = self.with(&id, |t| {
            let (open, changed) = (t.is_open(), t.changed());
            let can = t.sends() && !t.rec.removed && !t.resent && (!open || !changed.is_empty());
            // Once, however often that's asked for.
            t.resent |= can;
            let rec = &t.rec;
            let how = SendOptions {
                message: rec.note.clone(),
                modules: rec.modules.clone(),
                // Of a file that's another one, the others have nothing.
                share: rec.share.clone().filter(|_| !open),
            };
            let (files, paths): (Vec<_>, Vec<_>) = changed.into_iter().unzip();
            let paths = if open { paths } else { rec.paths.clone() };
            let without = (open && (files.len() as u64) < rec.files).then_some(files);
            can.then_some((rec.peer, paths, how, without))
        });
        let (peer, paths, how, without) = of.flatten().ok_or_else(|| {
            Error::Other(
                "Only what was sent from here, and is over or was changed since, can be sent again."
                    .into(),
            )
        })?;
        let sent = self.start_send(peer, paths, how).await;
        self.with(&id, |t| t.resent &= sent.is_ok() && without.is_none());
        // Its user may have been faster.
        match without.filter(|_| sent.is_ok()) {
            Some(files) => {
                _ = self.goes(id, |t| {
                    files.iter().for_each(|f| t.leave(*f..*f + 1));
                    t.rec.deal.again();
                });
                self.settle(&id);
            }
            None if sent.is_ok() => {
                _ = self.cancel(id, false);
                _ = self.remove(id);
            }
            None => {}
        }
        sent
    }

    /// Whoever wanted it knows, and nobody else has to.
    fn not_begun(&self, id: TransferId, e: Error) -> Error {
        let _ = self.cancel(id, false);
        let _ = self.remove(id);
        e
    }

    async fn new_send(
        &self,
        peer: PeerId,
        paths: Vec<PathBuf>,
        opts: SendOptions,
    ) -> Result<TransferId> {
        if peer == self.peer_id() {
            return Err(Error::Other("That's this device itself.".into()));
        }
        if self.is_blocked(&peer) {
            return Err(Error::Other(
                "You blocked this device: unblock it to send to it.".into(),
            ));
        }
        let node = self.clone();
        let picked = tokio::task::spawn_blocking(move || node.picked(paths)).await;
        let (paths, drives, first) = joined(picked)?;
        let mut rec = Record::new(TransferId::random(), peer, Deal::give());
        rec.note = opts.message;
        let modules = opts.modules;
        rec.modules = Some(modules.unwrap_or_else(|| self.inner.changers.usual()));
        rec.share = opts.share;
        (rec.paths, rec.drives, rec.first) = (paths, drives, first);
        rec.deal.wait(Waits::METERED, self.inner.policy.holding());
        let id = rec.id;
        {
            let mut st = self.inner.st.lock().unwrap();
            if self.is_shut_down() {
                return Err(Error::Other(
                    "FileShare is shutting down; send again once it has restarted.".into(),
                ));
            }
            // Someone in a group may not even be known by name.
            if rec.share.is_none() {
                st.deals_with(peer);
            }
            let mut t = Transfer::new(rec, &self.inner.drives);
            // That's about to be done.
            t.look_at = Some(Instant::now() + AT_ONCE);
            t.save(&self.inner.store)?;
            st.transfers.insert(id, t);
            // Try to reach them now, not only when it's their turn.
            st.backoff.remove(&peer);
        }
        self.inner.wake.notify_one();
        self.emit_update(&id);
        Ok(id)
    }

    /// Where that really is, what it's on, and how to show it until it's known what's in it.
    fn picked(
        &self,
        paths: Vec<PathBuf>,
    ) -> Result<(Vec<PathBuf>, Vec<PathBuf>, Vec<list::Entry>)> {
        let on = self.inner.drives.only(&[]);
        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let real = match std::fs::canonicalize(&p) {
                Ok(real) => real,
                Err(e) => return Err(self.unreadable(&on, p, e)),
            };
            self.note_drive(&real);
            // Its user picked what's there now, whatever was before.
            match holds(&real) && self.inner.drives.away(&real).is_some() {
                true => _ = on.note(&real),
                false => on.add(self.inner.drives.of(&real)),
            }
            out.push(real);
        }
        if out.is_empty() {
            return Err(Error::Other("Nothing was picked to send.".into()));
        }
        let walk = Walk::new(&out)?;
        let entry = |(name, One(at)): (&String, &One)| {
            let mut entry = walk::entry(name.clone(), &std::fs::metadata(at).ok()?);
            if at.is_dir() {
                entry.size = 0;
            }
            Some(entry)
        };
        let first = walk.real.iter().take(FIRST_FILES).filter_map(entry);
        let first = first.collect();
        Ok((out, on.waited(), first))
    }

    /// If it's the drive that's away, that's why.
    fn unreadable(&self, drives: &Drives, path: PathBuf, e: io::Error) -> Error {
        let away = drives.away(&path);
        match away.or_else(|| self.inner.drives.away(&path)) {
            Some(at) => Error::Away(at),
            None => Error::Unreadable(path, e),
        }
    }

    /// Find all files of a send, and offer them. If that doesn't work it waits, and says why.
    pub(super) async fn lists(&self, id: TransferId) -> Result<()> {
        let of = self.with(&id, |t| {
            if !t.sends() || t.rec.listed || t.looking || !t.is_open() {
                return None;
            }
            (t.looking, t.look_at) = (true, None);
            t.give.listing = Arc::default();
            Some((t.rec.clone(), t.give.listing.clone()))
        });
        let Some((rec, listing)) = of.flatten() else {
            return Ok(());
        };
        let peer = rec.peer;
        let found = self.find_all(rec, &listing).await;
        let mut said = None;
        let me = self.peer_id();
        let done = self.deals(&id, |t| {
            if !Arc::ptr_eq(&t.give.listing, &listing) || !t.is_open() {
                return Err(stopped());
            }
            t.looking = false;
            let (waits, e) = match found {
                Ok(found) => match t.lists(found) {
                    Ok(()) => {
                        t.meets(me);
                        said = t.rec.passed.clone();
                        t.rec.deal.wait(Waits::FILES, false);
                        t.rec.deal.wait(Waits::MODULE, false);
                        t.looked = 0;
                        t.look_later();
                        return Ok(());
                    }
                    Err(e) => (Waits::FILES, e),
                },
                Err(e) => e,
            };
            let why = e.to_string();
            t.rec.why = Some(format!("{}.", why.trim_end_matches('.')));
            t.rec.deal.wait(waits, true);
            t.look_later();
            Err(e)
        });
        done.unwrap_or_else(|| Err(stopped()))?;
        if let Some(message) = said {
            self.emit(Event::Warning {
                id: Some(id),
                peer: None,
                message,
            });
        }
        // Better now than once it was accepted there.
        let mut st = self.inner.st.lock().unwrap();
        if st.knows(&peer) {
            if let Some(t) = st.transfers.get_mut(&id) {
                self.agree_now(t);
            }
        }
        Ok(())
    }

    /// What's wrong is with the files, or with a module.
    async fn find_all(&self, rec: Record, listing: &Arc<Listing>) -> Result<Found, (Waits, Error)> {
        let files = |e| (Waits::FILES, e);
        let chosen = rec.modules.clone().unwrap_or_default();
        let (before, packs) = self.chosen(&chosen).await.map_err(|e| (Waits::MODULE, e))?;
        let (node, of, stops) = (self.clone(), rec.clone(), listing.clone());
        let alone = before.is_empty();
        let found = tokio::task::spawn_blocking(move || node.walk(of, &stops, alone)).await;
        let (mut found, given) = joined(found).map_err(files)?;
        if !alone {
            let given = given.into_iter().map(|(_, file)| file).collect();
            let new = self.change_first(&rec, before, given, &listing.stops).await;
            let new = new.map_err(|e| (Waits::MODULE, e))?;
            let real = found.real;
            let at = self.inner.store.list(&rec.id);
            let listed = tokio::task::spawn_blocking(move || made_of(new, real, at)).await;
            (found.list, found.real) = joined(listed).map_err(files)?;
            found.made = Some(self.made(&rec.id)).filter(|d| d.exists());
        }
        found.packs = packs;
        if let Some(share) = rec.share {
            let at = found.list.path().to_path_buf();
            let name = move || shares::name(&share, &at).map_err(Error::from);
            let name = joined(tokio::task::spawn_blocking(name).await);
            found.common = Some(name.map_err(files)?);
        }
        Ok(found)
    }

    /// All files that were picked. If it isn't `alone`, those that change them get a list of them.
    #[allow(clippy::type_complexity)]
    fn walk(
        &self,
        rec: Record,
        listing: &Listing,
        alone: bool,
    ) -> Result<(Found, Vec<(list::Entry, SourceFile)>)> {
        let drives = self.inner.drives.only(&rec.drives);
        for path in &rec.paths {
            if !rec.anyway {
                std::fs::metadata(path).map_err(|e| self.unreadable(&drives, path.clone(), e))?;
            }
        }
        #[cfg(all(test, target_os = "linux"))]
        rec.paths
            .iter()
            .for_each(|p| disk::answers(&disk::listed(p)));
        let mut walk = Walk::new(&rec.paths)?;
        (walk.anyway, walk.drives) = (rec.anyway, drives.clone());
        let mut list = List::new(self.inner.store.list(&rec.id))?;
        let mut given = Vec::new();
        let mut told = Instant::now();
        while let Some((entry, path)) = walk.next_file()? {
            if listing.stops.load(Ordering::Relaxed) || self.is_shut_down() {
                return Err(stopped());
            }
            listing.files.fetch_add(1, Ordering::Relaxed);
            listing.bytes.fetch_add(entry.size, Ordering::Relaxed);
            if told.elapsed() > Duration::from_millis(500) {
                told = Instant::now();
                self.emit_update(&rec.id);
            }
            if alone {
                list.push(entry)?;
            } else {
                let rel = entry.path.clone();
                given.push((entry, SourceFile { path, rel }));
            }
        }
        list.save()?;
        let passed = walk.passed.told();
        if list.files() == 0 && given.is_empty() {
            let why = passed.unwrap_or_else(|| "nothing to send: the folders are empty".into());
            return Err(Error::Other(why));
        }
        let found = Found {
            list,
            passed,
            real: walk.real,
            drives: drives.waited(),
            packs: Vec::new(),
            made: None,
            common: None,
        };
        Ok((found, given))
    }
}

/// The list of what modules made of the files.
fn made_of(
    mut files: Vec<SourceFile>,
    mut real: BTreeMap<String, One>,
    at: PathBuf,
) -> Result<(List, BTreeMap<String, One>)> {
    files.sort_by(|a, b| list::order(&a.rel, &b.rel));
    let mut list = List::new(at)?;
    for SourceFile { path, rel } in files {
        let meta = std::fs::metadata(&path).map_err(|e| Error::Unreadable(path.clone(), e))?;
        if walk::real(&real, &rel).as_ref() != Some(&path) {
            real.insert(rel.clone(), One(path));
        }
        list.push(walk::entry(rel, &meta))?;
    }
    list.save()?;
    Ok((list, real))
}

impl Transfer {
    fn lists(&mut self, found: Found) -> Result<()> {
        let rec = &mut self.rec;
        (rec.files, rec.bytes) = (found.list.files(), found.list.bytes());
        rec.first = first_of(&found.list)?;
        (rec.real, rec.drives, rec.made) = (found.real, found.drives, found.made);
        (rec.passed, rec.listed) = (found.passed, true);
        // What a module makes of it only this one can read.
        let same = found.packs.iter().all(|m| m == ZSTD);
        let with = rec
            .share
            .as_ref()
            .is_some_and(|s| s.with.contains(&rec.peer));
        rec.common = found.common.filter(|_| same && with);
        rec.packs = found.packs;
        rec.deal.want(Wanted {
            files: rec.files,
            bytes: rec.bytes,
            without: 0,
        });
        self.pages = found.list.pages();
        self.list = Some(found.list);
        Ok(())
    }
}

// ----- what's asked ----------------------------------------------------------------

impl Node {
    /// Whether a transfer to them runs. If there's no such one, they get to know.
    fn gives(&self, ctx: &SessCtx, id: &TransferId) -> Option<bool> {
        let runs = |t: &mut Transfer| t.sends_to(&ctx.peer).then(|| t.is_moving());
        let runs = self.with(id, runs).flatten();
        if runs.is_none() {
            let over = self.over(&ctx.peer, id).into_iter();
            over.for_each(|m| ctx.ctl.reply(m));
        }
        runs
    }

    /// What to say of one that isn't there. While all of this ends none is, but they go on later.
    fn over(&self, peer: &PeerId, id: &TransferId) -> Option<Msg> {
        let how = self.inner.st.lock().unwrap().how_it_ended(peer, id);
        (!self.is_shut_down()).then_some(Msg::Over { id: *id, how })
    }

    pub(super) fn on_get_list(&self, ctx: &SessCtx, id: TransferId, page: u64) -> Result<()> {
        if self.gives(ctx, &id).is_none() {
            return Ok(());
        }
        let there = |t: &mut Transfer| Some(page < t.list.as_ref()?.pages());
        match self.with(&id, there).flatten() {
            Some(false) => Err(Error::protocol("no such page")),
            _ => ctx.asked.add([(id, What::Page(page))]),
        }
    }

    fn page(&self, peer: &PeerId, id: TransferId, page: u64) -> Result<Vec<Msg>> {
        let data = self.with(&id, |t| {
            let raw = |list: &List| list.raw(page).transpose();
            t.sends_to(peer).then(|| t.list.as_ref().and_then(raw))
        });
        match data.flatten() {
            Some(Some(Ok(data))) => Ok(vec![Msg::List { id, page, data }]),
            Some(Some(Err(e))) => self.no_list(&id, e).map(|()| Vec::new()),
            Some(None) => Ok(Vec::new()),
            None => Ok(self.over(peer, &id).into_iter().collect()),
        }
    }

    /// If it's damaged or isn't there any more, nothing can come of it. Any other error may pass.
    fn no_list(&self, id: &TransferId, e: Error) -> Result<()> {
        let of_the_system = |e: &io::Error| e.raw_os_error().is_some();
        if matches!(&e, Error::Io(e) if of_the_system(e) && e.kind() != ErrorKind::NotFound) {
            return Err(e);
        }
        self.deals(id, |t| {
            t.rec.why = Some(format!("The list of its files can't be read: {e}."));
            t.rec.deal.say(rules::Says::Stops);
        });
        Ok(())
    }

    pub(super) fn on_get_cuts(&self, ctx: &SessCtx, id: TransferId, of: Region) -> Result<()> {
        match self.gives(ctx, &id) {
            Some(true) => ctx.asked.add([(id, What::Cuts(of))]),
            Some(false) => {
                let (cuts, not) = Default::default();
                ctx.ctl.reply(Msg::Cuts { id, of, cuts, not });
                Ok(())
            }
            None => Ok(()),
        }
    }

    pub(super) fn on_get(&self, ctx: &SessCtx, id: TransferId, what: Vec<At>) -> Result<()> {
        if self.may_ask(&ctx.peer, &id) {
            let all = what.into_iter().map(|at| (id, What::Piece(at)));
            return ctx.asked.add(all);
        }
        match self.gives(ctx, &id) {
            Some(true) => {}
            Some(false) => {
                let not = Vec::new();
                ctx.ctl.reply(Msg::Without { id, what, not });
                return Ok(());
            }
            None => return Ok(()),
        }
        // Over another path it was too slow for them, if only for our limits. That's said there: if
        // this one comes late, that's where they wait for it by now.
        let elsewhere = self.elsewhere(ctx);
        if !elsewhere.is_empty() {
            let these: BTreeSet<_> = what.iter().copied().collect();
            for (other, ctl) in &elsewhere {
                let gone = withdrawn(other, id, |at| these.contains(at));
                gone.into_iter().for_each(|m| ctl.reply(m));
            }
        }
        let all = what.into_iter().map(|at| (id, What::Piece(at)));
        ctx.asked.add(all)
    }

    /// Its other sessions.
    fn elsewhere(&self, ctx: &SessCtx) -> Vec<(Arc<Asked>, Ctl)> {
        let st = self.inner.st.lock().unwrap();
        let others = st.sessions(&ctx.peer).iter().filter(|s| s.id != ctx.sid);
        others.map(|s| (s.asked.clone(), s.ctl.clone())).collect()
    }

    /// The receiver has this much by now.
    pub(super) fn on_got(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        got: (u64, u64),
        new: Vec<Range<u64>>,
    ) {
        let progress = {
            let mut st = self.inner.st.lock().unwrap();
            let t = st.transfers.get_mut(&id);
            let Some(t) = t.filter(|t| t.sends_to(&ctx.peer) && t.is_open()) else {
                return;
            };
            t.got(got, new);
            t.more()
        };
        self.emit_progress(id, progress);
    }

    // ----- what goes out for it --------------------------------------------------

    /// What was asked for, and maybe more, as they go out.
    pub(super) async fn serve(&self, peer: PeerId, req: ServeReq, asked: &Asked) -> Served {
        loop {
            match self.serve_now(peer, &req, asked).await {
                Ok(served) => return served,
                // Too many files may be open. They wait for it, and nothing else does.
                Err(e) => tracing::warn!("a list can't be read right now: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// An error if the list can't be read right now.
    async fn serve_now(&self, peer: PeerId, req: &ServeReq, asked: &Asked) -> Result<Served> {
        let id = req.id;
        let said = match &req.what {
            What::Page(page) => self.page(&peer, id, *page)?,
            What::Cuts(of) => {
                let (cuts, not) = self.cuts(peer, id, of)?;
                let of = of.clone();
                vec![Msg::Cuts { id, of, cuts, not }]
            }
            What::Piece(at) if self.may_ask(&peer, &id) => {
                return Ok(self.passes_on(peer, id, *at, asked));
            }
            What::Piece(at) => match self.chain(&id).await {
                Ok(chain) => return self.pieces(peer, id, *at, asked, &chain).await,
                Err(e) => {
                    self.lacks(&id, e);
                    let (what, not) = (vec![*at], Vec::new());
                    vec![Msg::Without { id, what, not }]
                }
            },
        };
        Ok(Served { said, pieces: None })
    }

    /// What these files are made of. Neither if it doesn't run by now.
    fn cuts(
        &self,
        peer: PeerId,
        id: TransferId,
        of: &Region,
    ) -> Result<(Vec<(u32, Hash)>, Vec<Not>)> {
        let (said, sources, common) = match self.with(&id, |t| t.region(&peer, of)).flatten() {
            Some(Ok(all)) => all,
            Some(Err(e)) => return self.no_list(&id, e).map(|()| Default::default()),
            None => return Ok(Default::default()),
        };
        let how = self.inner.cfg.cut;
        let read = || fsio::as_it_waits(&sources, |s| cuts_of(s, &of.bytes, how));
        let mut mine = None;
        if let Some(common) = common {
            let same = (common, of.clone());
            let same = self.inner.known.lock().unwrap().of(same);
            let all = waiting(|| {
                same.get_or_init(|| {
                    let read = mine.insert(read()).iter();
                    let all = read.map(|r| r.as_ref()?.as_ref().ok());
                    let all: Option<Vec<_>> = all.collect();
                    all.map(|all| {
                        all.into_iter()
                            .flat_map(|(cuts, _)| cuts)
                            .copied()
                            .collect()
                    })
                })
            });
            if let Some(all) = all.as_ref().filter(|_| mine.is_none()) {
                return Ok((all.clone(), Vec::new()));
            }
        }
        let read = mine.unwrap_or_else(|| waiting(read));
        let mut it = Made::default();
        for (s, read) in sources.into_iter().zip(read) {
            it.add(s, read, said);
        }
        let gone = self.cannot(&id, std::mem::take(&mut it.bad));
        it.lose(gone, said);
        self.deals(&id, |t| {
            for (file, _, seen) in &it.good {
                t.reads(*file);
                if let Some(seen) = seen {
                    t.give.seen.entry(*file).or_insert_with(|| *seen);
                }
            }
        });
        Ok(it.said())
    }

    /// These can't be read right now. What to say of that.
    fn cannot(&self, id: &TransferId, bad: Vec<(Source, io::Error)>) -> Vec<(Range<u64>, Why)> {
        if bad.is_empty() {
            return Vec::new();
        }
        let mut all: Vec<(Range<u64>, Why)> = Vec::new();
        for (s, e) in bad {
            // If all that was picked isn't there, that needn't be found out for each.
            if all.iter().any(|(files, _)| files.contains(&s.of.index)) {
                continue;
            }
            let (files, why, what) = self.wrong(id, s, e);
            self.deals(id, |t| t.holds(files.clone(), why, what));
            all.push((files, why));
        }
        self.emit_update(id);
        all
    }

    /// What's wrong with this one, and with which others. And what to say of it here, if there's more.
    fn wrong(&self, id: &TransferId, s: Source, e: io::Error) -> (Range<u64>, Why, Option<String>) {
        let index = s.of.index;
        let drives = self.with(id, |t| t.get.staging.drives.clone());
        let drives = drives.unwrap_or_default();
        let whole = self.with(id, |t| {
            let top = top(&s.of);
            let files = t.list.as_ref()?.folder(top).ok()?;
            Some((t.source_of(top)?, files))
        });
        let whole = whole.flatten().filter(|(_, files)| files.contains(&index));
        let (gone, at) = waiting(|| {
            let whole = whole.and_then(|(root, files)| Some((away(&drives, &root)?, files)));
            let own = s.at.as_ref().and_then(|at| drives.away(at));
            (whole, own)
        });
        let once = s.at.as_ref().is_some_and(|at| self.inner.drives.once(at));
        let why = match e.kind() {
            ErrorKind::NotFound if once => Why::Gone,
            ErrorKind::NotFound => Why::Away,
            ErrorKind::UnexpectedEof => Why::Changed,
            _ => Why::Unreadable,
        };
        let (files, at) = match gone {
            Some((at, files)) => (files, Some(at)),
            None => (index..index + 1, at),
        };
        let why = if at.is_some() && why != Why::Gone {
            Why::Away
        } else {
            why
        };
        let what = at.map(|at| Error::Away(at).to_string() + ".");
        let what = what.or_else(|| match why {
            Why::Unreadable => {
                let at = s.at.unwrap_or_default();
                Some(manifest::unreadable_at(&at, &e) + ".")
            }
            _ => None,
        });
        (files, why, what)
    }

    /// Where they may have that from now. An error if the list can't be read right now.
    fn source(&self, peer: &PeerId, id: &TransferId, at: At) -> Result<Option<Source>> {
        match self.with(id, |t| t.may_give(peer, at)) {
            Some(Err(e)) => self.no_list(id, e).map(|()| None),
            of => Ok(of.transpose()?.flatten()),
        }
    }

    /// This piece, and maybe more with it: where each comes from, if they may have it.
    fn sought(
        &self,
        peer: &PeerId,
        id: &TransferId,
        first: At,
        asked: &Asked,
        alone: bool,
    ) -> Result<Vec<(At, Option<Source>)>> {
        let mut all = vec![(first, self.source(peer, id, first)?)];
        // Those of long files go with others of the same: how they do is known of each.
        let long = |s: &Source| (s.of.entry.size > LONG).then_some(s.of.index);
        if let Some(which) = all[0].1.as_ref().filter(|_| !alone).map(long) {
            for at in self.together(peer, id, first, asked) {
                match self.source(peer, id, at) {
                    Ok(Some(s)) if long(&s) == which => all.push((at, Some(s))),
                    // They may have asked for too much meanwhile.
                    _ if asked.add([(*id, What::Piece(at))]).is_err() => all.push((at, None)),
                    _ => {}
                }
            }
        }
        Ok(all)
    }

    /// What's read of this piece, and maybe of more with it.
    fn reads(
        &self,
        peer: &PeerId,
        id: &TransferId,
        first: At,
        asked: &Asked,
        alone: bool,
    ) -> Result<Pieces> {
        let said = self.with(id, |t| t.rec.deal.mine.n).unwrap_or(0);
        let all = self.sought(peer, id, first, asked, alone)?;
        let read = waiting(|| {
            fsio::as_it_waits(&all, |((at, len), s)| {
                let s = s.as_ref()?;
                let bytes = *at..*at + u64::from(*len);
                Some(read_source(s, s.at.as_ref()?, bytes, true))
            })
        });
        let mut it = Pieces::default();
        for ((at, s), read) in all.into_iter().zip(read) {
            it.add(at, s, read, said);
        }
        for (files, why) in self.cannot(id, std::mem::take(&mut it.bad)) {
            note(&mut it.left, files, (why, said));
        }
        Ok(it)
    }

    /// The piece that was asked for, and maybe more with it.
    async fn pieces(
        &self,
        peer: PeerId,
        id: TransferId,
        first: At,
        asked: &Asked,
        chain: &[Arc<dyn Changer>],
    ) -> Result<Served> {
        let alone = !chain.iter().all(|c| c.name() == ZSTD);
        let mut it = self.reads(&peer, &id, first, asked, alone)?;
        if it.what.is_empty() {
            return Ok(it.served(id, None));
        }
        let (data, worth) = (std::mem::take(&mut it.data), !it.unfit);
        let raw = data.len() as u64;
        let packed = match alone {
            false => Ok(packed(data, worth && !chain.is_empty())),
            true => {
                let piece = Piece {
                    id,
                    file: it.good[0].0,
                    index: it.what[0].0,
                    name: std::mem::take(&mut it.name),
                };
                change::pack(chain, &piece, data, worth).await
            }
        };
        Ok(self.goes_out(id, it, packed, raw))
    }

    /// What was read goes out as it was `packed`, from so many bytes.
    fn goes_out(
        &self,
        id: TransferId,
        mut it: Pieces,
        packed: Result<(Vec<u8>, Vec<String>)>,
        raw: u64,
    ) -> Served {
        let packed = packed.map_err(|e| self.lacks(&id, e)).ok();
        if let Some((data, _)) = &packed {
            let (good, size) = (std::mem::take(&mut it.good), (data.len() as u64, raw));
            self.deals(&id, |t| t.gave(&it.what, good, size));
        }
        it.served(id, packed)
    }

    /// Small pieces that wait too and may go with this one. They're compressed better together, and
    /// thousands of tiny files take fewer messages. Only a quarter of all, or nothing is on the way
    /// while the next are asked for, and what may be sent in a second.
    pub(super) fn together(
        &self,
        peer: &PeerId,
        id: &TransferId,
        first: At,
        asked: &Asked,
    ) -> Vec<At> {
        let (mut next, waiting) = asked.waiting(id, MAX_RANGES - 1);
        // They may have asked for it again just now.
        next.retain(|at| *at != first);
        let (theirs, its) = {
            let st = self.inner.st.lock().unwrap();
            let theirs = st.peers.get(peer).and_then(|p| p.limits.upload);
            (theirs, st.transfers.get(id).and_then(|t| t.rec.rate_limit))
        };
        let limit = [self.inner.policy.limits().upload, theirs, its];
        let limit = limit.into_iter().flatten().min();
        let limit = limit.map_or(usize::MAX, |l| l as usize);
        let most = self.inner.cfg.together.min(limit);
        asked.take(id, those_that_fit(first, next, waiting, most))
    }

    /// A module doesn't do what it has to.
    pub(super) fn lacks(&self, id: &TransferId, e: Error) {
        self.deals(id, |t| t.lacks(e));
    }

    /// See whether files that couldn't be read are back.
    pub(super) fn look_held(&self, id: TransferId) {
        let some = self.with(&id, |t| {
            if t.looking || !t.sends() || !t.is_open() {
                return None;
            }
            let list = t.list.as_ref()?;
            let from = t.give.looked;
            let all = t.give.held.range(from..).chain(t.give.held.range(..from));
            let some = all.filter(|(_, (_, why, _))| *why != Why::Gone).take(LOOKS);
            let some = some.filter_map(|(f, (to, why, _))| {
                let of = list.get(*f).ok()?;
                // All that was picked: is that there?
                let whole = (to - f > 1).then(|| t.source_of(top(&of)));
                Some((of, (whole.flatten(), *why)))
            });
            let (some, whole): (Vec<_>, Vec<_>) = some.unzip();
            t.give.looked = some.last().map_or(0, |of| of.index + 1);
            (t.looking, t.look_at) = (true, None);
            let some = t.sources(some).into_iter().zip(whole);
            Some((some.collect::<Vec<_>>(), t.get.staging.drives.clone()))
        });
        let Some((some, drives)) = some.flatten() else {
            return;
        };
        // Or something else is wrong with it than before: nothing is there, or another one.
        let there = fsio::as_it_waits(&some, |(s, (whole, was))| match (whole, &s.at) {
            (Some(root), _) => (away(&drives, root).is_none(), None),
            (None, at) => {
                let bad = at.as_ref().and_then(|at| open_source(s, at).err());
                let is = |e: &io::Error| e.kind() == ErrorKind::UnexpectedEof;
                let is_new = |e: &io::Error| is(e) != (*was == Why::Changed);
                (bad.is_none(), bad.filter(is_new))
            }
        });
        let some = some.into_iter().map(|(s, _)| s).collect();
        let other = self.deals(&id, |t| t.looked_held(some, there));
        self.cannot(&id, other.unwrap_or_default());
    }
}

/// Those of the next pieces that go with the first one, if so many wait and `most` bytes may go.
fn those_that_fit(first: At, next: Vec<At>, waiting: usize, most: usize) -> Vec<At> {
    let sum: usize = next.iter().map(|at| at.1 as usize).sum();
    let all = sum / next.len().max(1) * waiting;
    let mut size = first.1 as usize;
    let room = ((size + all) / 4).max(64 << 10).min(most);
    let fits = next.into_iter().take_while(|at| {
        size += at.1 as usize;
        size <= room
    });
    fits.collect()
}

/// Those of these pieces that waited here don't any more. What to say of that.
fn withdrawn(asked: &Asked, id: TransferId, these: impl Fn(&At) -> bool) -> Option<Msg> {
    let is = |req: &ServeReq| req.id == id && matches!(&req.what, What::Piece(at) if these(at));
    let gone = asked.withdraw(is).into_iter();
    let piece = |req: ServeReq| match req.what {
        What::Piece(at) => Some(at),
        _ => None,
    };
    let (what, not) = (Vec::from_iter(gone.filter_map(piece)), Vec::new());
    (!what.is_empty()).then_some(Msg::Without { id, what, not })
}

/// This, smaller if it's `worth` to try that and it can be, and what did that.
pub(super) fn packed(data: Vec<u8>, worth: bool) -> (Vec<u8>, Vec<String>) {
    let small = worth.then(|| change::smaller(&data));
    match small.and_then(|small| small.ok().flatten()) {
        Some(small) => (small, vec![ZSTD.to_string()]),
        None => (data, Vec::new()),
    }
}

/// Add these to the ones before, if they follow on them.
fn note(all: &mut Vec<Not>, files: Range<u64>, (why, said): (Why, u64)) {
    match all.last_mut() {
        Some(last) if last.why == why && last.files.end == files.start => {
            last.files.end = files.end;
        }
        _ => all.push(Not { files, why, said }),
    }
}

/// The file or folder that was picked.
fn top(of: &Listed) -> &str {
    let path = &of.entry.path;
    path.split('/').next().unwrap_or(path)
}

/// What isn't there: this, or the drive that it's on.
fn away(drives: &Drives, at: &Path) -> Option<PathBuf> {
    let gone = || (!at.exists()).then(|| at.to_path_buf());
    drives.away(at).or_else(gone)
}

/// Whether there's a file, or something in the folder.
fn holds(path: &Path) -> bool {
    std::fs::read_dir(path).map_or(true, |mut all| all.next().is_some())
}

/// It has to be what was listed. When it was changed since is known to the second, and better from
/// the first time on that it's read.
fn open_source(s: &Source, path: &Path) -> io::Result<(File, Option<SystemTime>)> {
    #[cfg(all(test, target_os = "linux"))]
    disk::answers(path);
    let file = manifest::open(path)?;
    let meta = file.metadata()?;
    let (is, was) = (walk::entry(String::new(), &meta), &s.of.entry);
    let changed = meta.modified().ok();
    let same = s.seen.is_none_or(|seen| seen.changed == changed);
    match (is.size, is.mtime) == (was.size, was.mtime) && same {
        true => Ok((file, changed)),
        false => Err(ErrorKind::UnexpectedEof.into()),
    }
}

/// What this file is made of, as far as it's among these bytes.
fn cuts_of(s: &Source, of: &Range<u64>, how: cdc::How) -> Read<(cdc::Cuts, Option<Seen>)> {
    let its = s.of.bytes();
    let its = its.start.max(of.start)..its.end.min(of.end);
    let at = s.at.as_ref()?;
    if its.is_empty() {
        return Some(Ok(Default::default()));
    }
    let read = read_source(s, at, its, false);
    Some(read.map(|(data, seen)| (how.cut(s.of.entry.size).bytes(&data), seen)))
}

fn anywhere() -> u64 {
    getrandom::u64().unwrap_or(0)
}

/// These bytes of the tape. Of a long file also what's to be known of it from now on.
fn read_source(
    s: &Source,
    path: &Path,
    bytes: Range<u64>,
    packs: bool,
) -> io::Result<(Vec<u8>, Option<Seen>)> {
    let (file, changed) = open_source(s, path)?;
    let read = |from: u64, len: u64| {
        let mut buf = vec![0; len as usize];
        fsio::read_at(&file, &mut buf, from)?;
        meter().add(Io::DiskRead, buf.len());
        Ok::<_, io::Error>(buf)
    };
    let data = read(bytes.start - s.of.start, bytes.end - bytes.start)?;
    let size = s.of.entry.size;
    let mut seen = s.seen.or((size > LONG).then_some(Seen {
        changed,
        worth: None,
    }));
    if let Some(seen) = seen.as_mut().filter(|seen| packs && seen.worth.is_none()) {
        // Anywhere in it: the start of many a file is unlike the rest.
        let mut worth = false;
        for _ in 0..BLOCKS {
            let at = anywhere() % (size / BLOCK) * BLOCK;
            worth |= matches!(change::smaller(&read(at, BLOCK)?), Ok(Some(_)));
            if worth {
                break;
            }
        }
        seen.worth = Some(worth);
    }
    Ok((data, seen))
}

/// What an honest sender says to what it's asked. Each question gets one of these, or, if the list
/// can't be read just now, it's tried again.
#[cfg(kani)]
pub(super) fn is_answer(question: &ServeReq, answer: &Msg) -> bool {
    // At once, not byte by byte.
    let number = |id: &TransferId| u128::from_ne_bytes(id.0);
    let its = |id: &TransferId| number(id) == number(&question.id);
    let once = |what: &[At], at: &At| what.iter().filter(|it| *it == at).count() == 1;
    match (&question.what, answer) {
        // They don't have it, or not any more.
        (_, Msg::Over { id, .. }) => its(id),
        (What::Page(of), Msg::List { id, page, .. }) => its(id) && page == of,
        // It's as long as what it says that it is.
        (What::Piece(at), Msg::Pieces { id, what, by, data }) => {
            let long: u64 = what.iter().map(|(_, len)| u64::from(*len)).sum();
            its(id) && once(what, at) && (!by.is_empty() || data.len() as u64 == long)
        }
        (What::Piece(at), Msg::Without { id, what, not }) => {
            its(id) && once(what, at) && not.iter().all(is_said)
        }
        // Neither: not now.
        (What::Cuts(about), Msg::Cuts { id, of, cuts, not }) => {
            let right = cuts.is_empty() && not.is_empty() || is_made_of(about, cuts, not);
            let some = cuts.iter().all(|(len, _)| *len > 0);
            its(id) && of == about && not.iter().all(is_said) && some && right
        }
        _ => false,
    }
}

/// Of each file it's said what all of it is made of that was asked for, or that it can't be had.
#[cfg(kani)]
fn is_made_of(about: &Region, cuts: &cdc::Cuts, not: &[Not]) -> bool {
    let (file, its) = (whole::one().file, &whole::one().bytes);
    if !about.files.contains(&file) {
        return true;
    }
    let long = its.end.min(about.bytes.end);
    let long = long.saturating_sub(its.start.max(about.bytes.start));
    let gone = not.iter().any(|not| not.files.contains(&file));
    let long = if gone { 0 } else { long };
    let sum = |some: &[(u32, Hash)]| some.iter().map(|(len, _)| u64::from(*len)).sum::<u64>();
    let alone = about.files.end - about.files.start == 1;
    // Those of the others are before and after it.
    match alone {
        true => sum(cuts) == long,
        false => (0..=cuts.len()).any(|n| (0..=n).any(|from| sum(&cuts[from..n]) == long)),
    }
}

/// What a sender says of files that it doesn't send.
#[cfg(kani)]
fn is_said(not: &Not) -> bool {
    let some = not.files.start < not.files.end && not.files.end <= whole::one().files;
    some && not.why != Why::Unsaved
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::{
        activity::ActivityMeter,
        list,
        ranges::known,
        whole::{any_one, anything, one},
    };
    use std::{
        cmp::PartialEq as Same,
        mem::ManuallyDrop,
        ptr::{addr_of, addr_of_mut, write},
    };

    /// One that's sent, or was, or isn't yet: with anything in it.
    fn any() -> ManuallyDrop<Transfer> {
        any_one();
        let mut t = ManuallyDrop::new(anything::<Transfer>());
        let has = kani::any::<bool>().then(list::known::any);
        // Whatever was in it is nothing.
        unsafe {
            write(&mut t.rec.deal, kani::any());
            write(&mut t.rec.peer, kani::any());
            write(&mut t.rec.listed, kani::any());
            (t.rec.files, t.rec.bytes) = (one().files, one().all);
            write(&mut t.rec.left, known::any());
            write(&mut t.rec.why, None);
            write(&mut t.list, has);
            write(&mut t.give, Give::default());
            write(&mut t.looking, kani::any());
            write(&mut t.looked, kani::any_where(|n| *n < 1 << 30));
            write(&mut t.look_at, None);
        }
        t
    }

    crate::engine::crash::kept! {
        /// Whatever waits, and however much of it: pieces that go together are the next ones in order,
        /// and all of them are no longer than the longest may be.
        #[kani::unwind(5)]
        fn what_goes_together_fits() {
            let len = || kani::any_where(|len| *len <= manifest::MAX_CHUNK_SIZE);
            let (first, next) = ((kani::any(), len()), [(0, len()), (1, len()), (2, len())]);
            let some = kani::any_where(|n| *n <= next.len());
            let waiting = kani::any_where(|n| some <= *n && *n <= 1 << 14);
            // That's what it is but in tests, if there's no limit.
            let most = kani::any_where(|n| *n <= manifest::MAX_CHUNK_SIZE as usize);
            let all = match some {
                0 => Vec::new(),
                1 => vec![next[0]],
                2 => vec![next[0], next[1]],
                _ => vec![next[0], next[1], next[2]],
            };
            let with = those_that_fit(first, all, waiting, most);
            let mut sum = u64::from(first.1);
            for (n, at) in with.iter().enumerate() {
                assert!(at.0 == n as u64);
                sum += u64::from(at.1);
            }
            assert!(with.len() <= some && sum <= manifest::MAX_CHUNK_SIZE.into());
            kani::cover!(with.len() == 3, "all of them go");
            kani::cover!(with.is_empty() && some > 0, "there's no room for another");
        }
    }

    /// Whatever they ask for: only what's in one file, and of that nothing that's left out, and only
    /// if it's sent to them and runs. That much they get.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(Ranges::has, known::has)]
    #[kani::stub(List::bytes, list::known::bytes)]
    #[kani::stub(List::at, list::known::at)]
    #[kani::stub(Transfer::source_of, somewhere)]
    #[kani::stub(<PeerId as Same>::eq, is_who)]
    fn only_what_is_theirs_is_looked_for() {
        let t = any();
        let (peer, at, len): (PeerId, u64, u32) = kani::any();
        let (its, there) = (&one().bytes, t.list.is_some());
        let theirs = t.sends() && t.rec.peer == peer && t.rec.listed && there;
        let theirs = theirs && t.is_moving();
        let end = u128::from(at) + u128::from(len);
        let within = its.contains(&at) && end <= its.end.into();
        match t.may_give(&peer, (at, len)) {
            Ok(Some(s)) => {
                assert!(theirs);
                let of = s.of.bytes();
                assert!(of.contains(&at) && end <= of.end.into());
                if its.contains(&at) {
                    assert!(s.of.index == one().file && of == *its);
                    assert!(s.at.is_none() || !known::has_file(&t.rec.left));
                    kani::cover!(s.at.is_none(), "it's left out");
                }
                kani::cover!(s.at.is_some(), "it's there");
                std::mem::forget(s);
            }
            Ok(None) => {
                assert!(!theirs || !within, "they'd never get it");
                kani::cover!(theirs && at < one().all, "it's in two files");
            }
            Err(e) => {
                kani::cover!(true, "the list can't be read");
                std::mem::forget(e);
            }
        }
    }

    /// The files that were asked about.
    static mut ABOUT: Range<u64> = 0..0;

    fn those(_: &List, files: Range<u64>, _: usize) -> Result<Vec<Listed>> {
        assert!(files == unsafe { (*addr_of!(ABOUT)).clone() });
        match kani::any() {
            true => Ok(Vec::new()),
            false => Err(Error::Closed),
        }
    }

    fn no_sources(_: &Transfer, _: Vec<Listed>) -> Vec<Source> {
        Vec::new()
    }

    crate::engine::crash::kept! {
        /// If they ask what files are made of, that's only looked at if it's sent to them and runs.
        #[kani::unwind(4)]
        #[kani::stub(List::some, those)]
        #[kani::stub(Transfer::sources, no_sources)]
        #[kani::stub(<PeerId as Same>::eq, is_who)]
        fn only_who_it_is_sent_to_may_look_into_it() {
            let mut t = any();
            unsafe { write(&mut t.rec.common, None) };
            let peer: PeerId = kani::any();
            let theirs = t.sends() && t.rec.peer == peer && t.rec.listed && t.is_moving();
            let files = kani::any()..kani::any();
            unsafe { ABOUT = files.clone() };
            let bytes = kani::any()..kani::any();
            let looks = ManuallyDrop::new(t.region(&peer, &Region { files, bytes }));
            assert!(looks.is_some() == (theirs && t.list.is_some()));
            kani::cover!(matches!(&*looks, Some(Ok(_))), "they may");
            kani::cover!(!theirs, "they may not");
        }
    }

    crate::engine::crash::kept! {
        /// A file that's left out has no place to be read from.
        #[kani::unwind(4)]
        #[kani::stub(Ranges::has, known::has)]
        #[kani::stub(Transfer::source_of, somewhere)]
        fn what_is_left_out_is_not_looked_for() {
            let t = any();
            let its = list::known::its(one().file, 0..0);
            let all = ManuallyDrop::new(t.sources(vec![its]));
            assert!(all.len() == 1 && all[0].of.index == one().file);
            assert!(all[0].at.is_none() == known::has_file(&t.rec.left));
            kani::cover!(all[0].at.is_none(), "it's left out");
            kani::cover!(all[0].at.is_some(), "it's there");
        }
    }

    /// The same, but at once.
    fn is_who(a: &PeerId, b: &PeerId) -> bool {
        let [a, b] = [a, b].map(|it| unsafe { std::mem::transmute::<_, [u128; 2]>(it.0) });
        a[0] == b[0] && a[1] == b[1]
    }

    fn is_same(a: &TransferId, b: &TransferId) -> bool {
        u128::from_ne_bytes(a.0) == u128::from_ne_bytes(b.0)
    }

    fn somewhere(_: &Transfer, _: &str) -> Option<PathBuf> {
        Some(PathBuf::new())
    }

    static mut IT: Option<ManuallyDrop<Transfer>> = None;

    /// The one that it's about, as others leave it while nobody looks: it may stop or go on, or
    /// without some files.
    fn it() -> Option<&'static mut Transfer> {
        let t = unsafe { (*addr_of_mut!(IT)).as_mut() }?;
        t.rec.deal = kani::any();
        unsafe { write(&mut t.rec.left, known::any()) };
        kani::any::<bool>().then_some(t)
    }

    fn with<R>(_: &Node, _: &TransferId, what: impl FnOnce(&mut Transfer) -> R) -> Option<R> {
        it().map(what)
    }

    /// It's over by now: all that's known of it is what was said last, and that may be anything.
    fn gone<R>(_: &Node, _: &TransferId, _: impl FnOnce(&mut Transfer) -> R) -> Option<R> {
        None
    }

    /// It stops for good, and that's said.
    static mut STOPS: bool = false;

    fn at_once<R>(what: impl FnOnce() -> R) -> R {
        what()
    }

    fn one_by_one<T: Sync, R: Send>(all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
        all.iter().map(it).collect()
    }

    fn text(_: std::fmt::Arguments<'_>) -> String {
        String::new()
    }

    /// One that waited too, and is taken along if it may. Or it waits on.
    static mut OTHER: Option<At> = None;
    static mut WAITS: bool = false;

    fn together(_: &Node, _: &PeerId, _: &TransferId, first: At, _: &Asked) -> Vec<At> {
        let other: At = kani::any();
        kani::assume(other != first);
        unsafe { OTHER = Some(other) };
        vec![other]
    }

    fn waits_on(_: &Asked, these: impl IntoIterator<Item = (TransferId, What)>) -> Result<()> {
        let it = these.into_iter().next();
        let is = |(_, what)| matches!(what, What::Piece(at) if Some(at) == unsafe { OTHER });
        assert!(it.is_some_and(is));
        unsafe { WAITS = kani::any() };
        match unsafe { WAITS } {
            true => Ok(()),
            false => Err(Error::Closed),
        }
    }

    fn smaller(_: &[u8]) -> Result<Option<Vec<u8>>> {
        match kani::any() {
            0 => Ok(Some(vec![0])),
            1 => Ok(None),
            _ => Err(Error::Closed),
        }
    }

    fn node() -> ManuallyDrop<Node> {
        let inner = Arc::<std::mem::MaybeUninit<Inner>>::new_uninit();
        ManuallyDrop::new(Node {
            inner: unsafe { std::mem::transmute(inner) },
        })
    }

    const ID: TransferId = TransferId([0; 16]);

    /// Whether that's where the piece is.
    fn is_from((at, len): At, s: &Source) -> bool {
        let end = u128::from(at) + u128::from(len);
        let its = s.of.bytes();
        its.contains(&at) && end <= its.end.into() && s.of.index < one().files
    }

    /// Any place that it may come from.
    fn source(at: At) -> Option<Source> {
        let (start, end) = (kani::any(), kani::any());
        kani::assume(start <= at.0 && at.0 < end && end <= one().all);
        let of = Source {
            of: list::known::its(kani::any(), start..end),
            at: kani::any::<bool>().then(PathBuf::new),
            seen: None,
        };
        kani::any_where(|is: &bool| !*is || is_from(at, &of)).then_some(of)
    }

    /// In place of [`Node::source`]: what's proven of it.
    fn source_or_not(_: &Node, _: &PeerId, _: &TransferId, at: At) -> Result<Option<Source>> {
        match kani::any() {
            true => Ok(source(at)),
            false => Err(Error::Closed),
        }
    }

    crate::engine::crash::kept! {
        /// Whatever happens to the transfer meanwhile: one that's taken along to be sent with the
        /// first one is among them once, or waits on.
        #[kani::unwind(5)]
        #[kani::stub(Node::source, source_or_not)]
        #[kani::stub(Node::together, together)]
        #[kani::stub(Asked::add, waits_on)]
        fn none_is_lost_on_the_way() {
            any_one();
            let first: At = kani::any();
            let asked = ManuallyDrop::new(Asked::default());
            let all = node().sought(&kani::any(), &ID, first, &asked, kani::any());
            let all = ManuallyDrop::new(all);
            let Ok(all) = &*all else {
                assert!(unsafe { OTHER.is_none() });
                return kani::cover!(true, "the list can't be read now");
            };
            assert!(all[0].0 == first && all.len() <= 2);
            let second = all.get(1).map(|(at, _)| *at);
            assert!(second == unsafe { OTHER }.filter(|_| unsafe { !WAITS }));
            kani::cover!(unsafe { WAITS }, "it waits on");
            kani::cover!(second.is_some() && all[1].1.is_some(), "both go");
            kani::cover!(second.is_some() && all[1].1.is_none(), "it can't wait on");
        }
    }

    /// What comes of reading one.
    #[derive(Clone, Copy, PartialEq)]
    enum How {
        Nowhere,
        LeftOut,
        Fails,
        Comes(u32),
    }

    /// Each by itself: that's much less to prove than whichever it is at once.
    fn each(what: impl Fn(How)) {
        match kani::any() {
            0 => what(How::Nowhere),
            1 => what(How::LeftOut),
            2 => what(How::Fails),
            3 => what(How::Comes(0)),
            _ => what(How::Comes(1)),
        }
    }

    crate::engine::crash::kept! {
        /// Whatever comes of reading one, and whatever came of those before it: it goes out or is
        /// said not to, once. What goes out is what was read, after the others.
        #[kani::unwind(5)]
        fn what_is_read_goes_out() {
            any_one();
            each(it_goes_out);
        }
    }

    fn it_goes_out(how: How) {
        let (before, no): (At, At) = kani::any();
        let (other, said): (u64, u64) = (kani::any_where(|f| *f < one().files), kani::any());
        let mut it = ManuallyDrop::new(Pieces {
            what: with_room(before),
            data: with_room(7),
            good: with_room((other, None)),
            lost: with_room(no),
            left: with_room(Not {
                files: other..other + 1,
                why: Why::Left,
                said,
            }),
            bad: Vec::with_capacity(1),
            ..Pieces::default()
        });
        let len = match how {
            How::Comes(len) => len,
            _ => kani::any(),
        };
        let (at, file) = ((kani::any_where(|at| *at < one().all), len), kani::any());
        let of = (how != How::Nowhere).then(|| Source {
            of: list::known::its(file, 0..0),
            at: None,
            seen: None,
        });
        kani::assume(file < one().files);
        // It's never looked at how long it is.
        let new = if len > 0 {
            vec![kani::any()]
        } else {
            Vec::new()
        };
        let read = match how {
            How::Nowhere | How::LeftOut => None,
            How::Fails => Some(Err(ErrorKind::NotFound.into())),
            How::Comes(len) if len > 0 => Some(Ok((vec![new[0]], None))),
            How::Comes(_) => Some(Ok((Vec::new(), None))),
        };
        it.add(at, of, read, said);
        assert!(it.what[0] == before && it.data[0] == 7 && it.lost[0] == no);
        assert!(it.left[0].files.contains(&other));
        if let How::Comes(_) = how {
            assert!(it.what.len() == 2 && it.what[1] == at && it.lost.len() == 1);
            assert!(it.good.len() == 2 && it.good[1].0 == file && it.data[1..] == new);
            return kani::cover!(true, "it comes");
        }
        assert!(it.lost.len() == 2 && it.lost[1] == at);
        assert!(it.what.len() == 1 && it.data.len() == 1 && it.good.len() == 1);
        assert!(it.bad.len() == usize::from(how == How::Fails));
        if how == How::Fails {
            assert!(it.bad[0].0.of.index == file);
            kani::cover!(true, "it can't be read");
        }
        if how == How::LeftOut {
            let last = &it.left[it.left.len() - 1];
            assert!(last.files.contains(&file) && last.why == Why::Left && last.said == said);
            kani::cover!(it.left.len() == 1, "and so is the one before it");
        }
    }

    /// What there is already, and room for one more.
    fn with_room<T>(it: T) -> Vec<T> {
        let mut all = Vec::with_capacity(4);
        all.push(it);
        all
    }

    /// Two that were asked for, and whether each comes.
    fn two(come: [bool; 2]) -> ([At; 2], Pieces) {
        let all: [At; 2] = [(kani::any(), 1), (kani::any(), 1)];
        kani::assume(all[0] != all[1]);
        let mut it = Pieces::default();
        (it.what, it.lost, it.data) = match come {
            [true, true] => (vec![all[0], all[1]], vec![], vec![1, 2]),
            [true, false] => (vec![all[0]], vec![all[1]], vec![1]),
            [false, true] => (vec![all[1]], vec![all[0]], vec![1]),
            [false, false] => (vec![], vec![all[0], all[1]], vec![]),
        };
        (all, it)
    }

    fn each_is_answered(come: [bool; 2], packed: bool) {
        let (all, mut it) = two(come);
        let data = std::mem::take(&mut it.data);
        let served = ManuallyDrop::new(it.served(ID, packed.then_some((data, Vec::new()))));
        let what = What::Piece(if kani::any() { all[0] } else { all[1] });
        let question = ServeReq { id: ID, what };
        let come = served.pieces.as_ref().map(|(m, _)| m);
        let mut times = usize::from(come.is_some_and(|m| is_answer(&question, m)));
        for n in 0..served.said.len() {
            times += usize::from(is_answer(&question, &served.said[n]));
        }
        assert!(times == 1);
    }

    crate::engine::crash::kept! {
        /// Whether they come or not, and whether a module did its part: each piece is in one message,
        /// and that says how long it is.
        #[kani::unwind(4)]
        #[kani::stub(<TransferId as Same>::eq, is_same)]
        fn each_piece_has_an_answer() {
            any_one();
            match kani::any() {
                0 => each_is_answered([true, true], true),
                1 => each_is_answered([true, false], true),
                2 => each_is_answered([false, true], true),
                3 => each_is_answered([true, true], false),
                4 => each_is_answered([true, false], false),
                5 => each_is_answered([false, true], false),
                _ => each_is_answered([false, false], false),
            }
            kani::cover!(true, "it can get this far");
        }
    }

    static mut HOW: [How; 2] = [How::Nowhere; 2];
    static mut ALL: [At; 2] = [(0, 0); 2];

    /// In place of [`Node::sought`]: two of them, in any files.
    fn two_sought(
        _: &Node,
        _: &PeerId,
        _: &TransferId,
        _: At,
        _: &Asked,
        _: bool,
    ) -> Result<Vec<(At, Option<Source>)>> {
        let from = |n: usize| {
            let how = unsafe { HOW[n] };
            let of = (how != How::Nowhere).then(|| Source {
                of: list::known::its(n as u64, 0..0),
                at: (how != How::LeftOut).then(PathBuf::new),
                seen: None,
            });
            (unsafe { ALL[n] }, of)
        };
        Ok(vec![from(0), from(1)])
    }

    /// What's known of each file, to tell them apart.
    fn which(n: usize) -> Seen {
        Seen {
            changed: None,
            worth: Some(n == 1),
        }
    }

    fn read_as_told(
        s: &Source,
        _: &Path,
        bytes: Range<u64>,
        _: bool,
    ) -> io::Result<(Vec<u8>, Option<Seen>)> {
        let n = s.of.index as usize;
        let (at, len) = unsafe { ALL[n] };
        assert!(bytes == (at..at + u64::from(len)));
        match unsafe { HOW[n] } {
            How::Comes(_) => Ok((Vec::new(), Some(which(n)))),
            _ => Err(ErrorKind::NotFound.into()),
        }
    }

    /// In place of [`Node::cannot`]: something is said of each.
    fn cannot(_: &Node, _: &TransferId, bad: Vec<(Source, io::Error)>) -> Vec<(Range<u64>, Why)> {
        let mut all = Vec::with_capacity(2);
        for n in 0..bad.len() {
            let its = bad[n].0.of.index;
            let files: Range<u64> = kani::any()..kani::any();
            kani::assume(files.contains(&its) && files.end <= one().files);
            all.push((files, any_why()));
        }
        std::mem::forget(bad);
        all
    }

    /// So many were added.
    static mut NTH: usize = 0;

    /// In place of [`Pieces::add`], which is proven above: each comes to it with what was read of it.
    fn is_next(
        it: &mut Pieces,
        at: At,
        of: Option<Source>,
        read: Read<(Vec<u8>, Option<Seen>)>,
        _: u64,
    ) {
        let n = unsafe { NTH };
        let how = unsafe { HOW[n] };
        assert!(at == unsafe { ALL[n] } && of.is_some() == (how != How::Nowhere));
        assert!(of.as_ref().is_none_or(|of| of.of.index == n as u64));
        match (of, read) {
            (Some(s), Some(Err(e))) => {
                assert!(how == How::Fails);
                it.bad.push((s, e));
            }
            (_, Some(Ok((_, seen)))) => {
                assert!(how == How::Comes(1));
                assert!(seen.is_some_and(|seen| seen.worth == which(n).worth));
            }
            (of, _) => {
                assert!(how == How::Nowhere || how == How::LeftOut);
                std::mem::forget(of);
            }
        }
        unsafe { NTH += 1 };
    }

    fn both_are_read(first: How, second: How) {
        any_one();
        unsafe {
            HOW = [first, second];
            ALL = [(kani::any(), 1), (kani::any(), 1)];
            kani::assume(ALL[0].0 < one().all && ALL[1].0 < one().all && ALL[0] != ALL[1]);
        }
        let asked = ManuallyDrop::new(Asked::default());
        let it = node().reads(&PeerId([0; 32]), &ID, unsafe { ALL[0] }, &asked, false);
        let it = ManuallyDrop::new(it);
        let Ok(it) = &*it else { unreachable!() };
        assert!(unsafe { NTH } == 2 && it.bad.is_empty());
        for n in 0..2 {
            let mut why = None;
            for not in 0..it.left.len() {
                let not = &it.left[not];
                why = why.or(not.files.contains(&(n as u64)).then_some(not.why));
            }
            assert!(why.is_some() || unsafe { HOW[n] } != How::Fails);
            assert!(why != Some(Why::Left));
        }
    }

    macro_rules! two {
        ($($name:ident: $first:expr, $second:expr;)*) => {$(crate::engine::crash::kept! {
            /// If one of two doesn't come, the other one still does, and it's said why that one
            /// doesn't.
            #[kani::unwind(4)]
            #[kani::stub(Node::with, gone)]
            #[kani::stub(Node::sought, two_sought)]
            #[kani::stub(Node::cannot, cannot)]
            #[kani::stub(Pieces::add, is_next)]
            #[kani::stub(read_source, read_as_told)]
            #[kani::stub(fsio::as_it_waits, one_by_one)]
            #[kani::stub(crate::engine::waiting, at_once)]
            fn $name() {
                both_are_read($first, $second);
                kani::cover!(true, "it can get this far");
            }
        })*};
    }

    two! {
        one_that_fails_holds_up_no_other: How::Fails, How::Comes(1);
        one_that_is_left_out_holds_up_no_other: How::LeftOut, How::Comes(1);
        what_came_goes_out_whatever_comes_next: How::Comes(1), How::Fails;
    }

    /// The disk may fail, or hold something else by now.
    fn opens(_: &Source, _: &Path) -> io::Result<(File, Option<SystemTime>)> {
        match kani::any() {
            true => Ok((unsafe { std::mem::transmute::<i32, File>(3) }, None)),
            false => Err(ErrorKind::UnexpectedEof.into()),
        }
    }

    /// What was read last, and how long the file is that it's read from.
    static mut READ: Option<Range<u64>> = None;
    static mut LONG_IS: u64 = 0;

    fn reads_at(_: &File, buf: &mut [u8], off: u64) -> io::Result<()> {
        let its = off..off + buf.len() as u64;
        assert!(its.end <= unsafe { LONG_IS }, "beyond the end");
        unsafe { READ = READ.take().or(Some(its)) };
        match kani::any() {
            true => Ok(()),
            false => Err(ErrorKind::UnexpectedEof.into()),
        }
    }

    fn close(_: &mut std::os::fd::OwnedFd) {}

    fn nobody_counts() -> &'static ActivityMeter {
        Box::leak(Box::new(anything()))
    }

    fn adds(_: &ActivityMeter, _: Io, _: usize) {}

    fn somewhere_in_it() -> u64 {
        kani::any()
    }

    crate::engine::crash::kept! {
        /// It's read where it is in that file, and never beyond its end, also when it's tried whether
        /// it gets smaller.
        #[kani::unwind(5)]
        #[kani::stub(open_source, opens)]
        #[kani::stub(anywhere, somewhere_in_it)]
        #[kani::stub(fsio::read_at, reads_at)]
        #[kani::stub(meter, nobody_counts)]
        #[kani::stub(ActivityMeter::add, adds)]
        #[kani::stub(change::smaller, smaller)]
        #[kani::stub(<std::os::fd::OwnedFd as std::ops::Drop>::drop, close)]
        fn it_is_read_where_it_is() {
            any_one();
            let (start, end) = (one().bytes.start, one().bytes.end);
            unsafe { LONG_IS = end - start };
            let s = Source {
                of: list::known::its(one().file, start..end),
                at: None,
                seen: None,
            };
            let s = ManuallyDrop::new(s);
            let (at, len): (u64, u32) = kani::any();
            kani::assume(is_from((at, len), &s) && len <= manifest::MAX_CHUNK_SIZE);
            let bytes = at..at + u64::from(len);
            let read = read_source(&s, Path::new(""), bytes, kani::any());
            let read = ManuallyDrop::new(read);
            if let Ok((data, seen)) = &*read {
                let from = at - start;
                assert!(data.len() == len as usize);
                assert!(unsafe { READ == Some(from..from + u64::from(len)) });
                kani::cover!(seen.is_some_and(|seen| seen.worth == Some(false)), "it's tried");
                kani::cover!(seen.is_none(), "it's short");
            }
            kani::cover!(read.is_err(), "it can't be read");
        }
    }

    // ----- the list ----------------------------------------------------------------

    /// Whether there's still such a transfer when it's told that it stops.
    static mut THERE: bool = false;

    fn deals_or_gone<R>(
        _: &Node,
        _: &TransferId,
        what: impl FnOnce(&mut Transfer) -> R,
    ) -> Option<R> {
        let t = it()?;
        unsafe { THERE = true };
        // Nobody ever said so much of one.
        kani::assume(t.rec.deal.mine.n < u64::MAX);
        let out = what(t);
        unsafe { STOPS |= t.rec.deal.end().is_some() };
        Some(out)
    }

    crate::engine::crash::kept! {
        /// If the list can't be read it's tried again only while that may pass. Or it's over, and
        /// that's said.
        #[kani::unwind(4)]
        #[kani::stub(Node::deals, deals_or_gone)]
        #[kani::stub(std::fmt::format, text)]
        fn without_its_list_it_is_over() {
            any_one();
            unsafe { IT = Some(any()) };
            let of_the_system = kani::any();
            let e = match kani::any() {
                0 => Error::Io(io::Error::from_raw_os_error(of_the_system)),
                1 => Error::Io(ErrorKind::UnexpectedEof.into()),
                _ => Error::Closed,
            };
            let may_pass = matches!(&e, Error::Io(e) if e.raw_os_error().is_some());
            match node().no_list(&ID, e) {
                Ok(()) => {
                    assert!(unsafe { STOPS || !THERE });
                    kani::cover!(unsafe { STOPS && may_pass }, "it isn't there any more");
                    kani::cover!(unsafe { STOPS && !may_pass }, "it's damaged");
                }
                Err(e) => {
                    assert!(may_pass && unsafe { !STOPS });
                    kani::cover!(true, "it's tried again");
                    std::mem::forget(e);
                }
            }
        }
    }

    /// In place of [`Node::no_list`]: what's proven of it.
    fn stops_or_not(_: &Node, _: &TransferId, e: Error) -> Result<()> {
        unsafe { STOPS = kani::any() };
        match unsafe { STOPS } {
            true => {
                std::mem::forget(e);
                Ok(())
            }
            false => Err(e),
        }
    }

    /// In place of [`Transfer::may_give`]: what's proven of it.
    fn may_or_not(_: &Transfer, _: &PeerId, at: At) -> Result<Option<Source>> {
        match kani::any() {
            true => Ok(source(at)),
            false => Err(Error::Closed),
        }
    }

    crate::engine::crash::kept! {
        /// If it isn't known where a piece is, they don't get it: it's not theirs, or it's over. Or
        /// it's tried again.
        #[kani::unwind(4)]
        #[kani::stub(Node::with, with)]
        #[kani::stub(Node::no_list, stops_or_not)]
        #[kani::stub(Transfer::may_give, may_or_not)]
        fn it_is_known_where_a_piece_is() {
            any_one();
            unsafe { IT = Some(any()) };
            let at: At = kani::any();
            let from = ManuallyDrop::new(node().source(&PeerId([0; 32]), &ID, at));
            match &*from {
                Ok(Some(s)) => {
                    assert!(is_from(at, s) && unsafe { !STOPS });
                    kani::cover!(true, "it's there");
                }
                Ok(None) => kani::cover!(unsafe { STOPS }, "it's over"),
                Err(_) => {
                    assert!(unsafe { !STOPS });
                    kani::cover!(true, "it's tried again");
                }
            }
        }
    }

    /// Whether what goes out was noted, whether anything does, and whether a module is at fault.
    static mut NOTED: bool = false;
    static mut GOES: Option<bool> = None;
    static mut LACKS: bool = false;

    fn is_noted(_: &mut Transfer, what: &[At], good: Vec<(u64, Option<Seen>)>, _: (u64, u64)) {
        assert!(what.len() == 1 && what[0] == unsafe { ALL[0] } && good.len() == 1);
        unsafe { NOTED = true };
    }

    /// In place of [`Pieces::served`], which is proven above.
    fn is_served(it: Pieces, _: TransferId, packed: Option<(Vec<u8>, Vec<String>)>) -> Served {
        assert!(it.what.len() == 1);
        unsafe { GOES = Some(packed.is_some()) };
        std::mem::forget((it, packed));
        Served::default()
    }

    fn is_at_fault(_: &Node, _: &TransferId, e: Error) {
        unsafe { LACKS = true };
        std::mem::forget(e);
    }

    crate::engine::crash::kept! {
        /// What goes out is noted, unless the transfer is gone by then. If a module can't do its part
        /// nothing does, and it's said to be at fault.
        #[kani::unwind(4)]
        #[kani::stub(Node::deals, deals_or_gone)]
        #[kani::stub(Node::lacks, is_at_fault)]
        #[kani::stub(Transfer::gave, is_noted)]
        #[kani::stub(Pieces::served, is_served)]
        fn what_goes_out_is_noted() {
            any_one();
            let it = Pieces {
                what: vec![(kani::any(), 1)],
                good: vec![(0, None)],
                ..Pieces::default()
            };
            unsafe { (IT, ALL[0]) = (Some(any()), it.what[0]) };
            let packs = kani::any();
            let packed = match packs {
                true => Ok((Vec::new(), Vec::new())),
                false => Err(Error::Closed),
            };
            std::mem::forget(node().goes_out(ID, it, packed, 1));
            assert!(unsafe { GOES == Some(packs) && LACKS != packs });
            assert!(unsafe { NOTED == (THERE && packs) });
            kani::cover!(!packs, "a module is at fault");
            kani::cover!(unsafe { NOTED }, "it's noted");
        }
    }

    /// Nobody would hear it: all of this ends.
    static mut ENDS: bool = false;

    fn over(_: &Node, _: &PeerId, id: &TransferId) -> Option<Msg> {
        unsafe { ENDS = kani::any() };
        (!unsafe { ENDS }).then_some(Msg::Over { id: *id, how: None })
    }

    /// Which page there is.
    static mut PAGE: u64 = 0;

    fn raw(_: &List, n: u64) -> Result<Option<Vec<u8>>> {
        match kani::any() {
            true => Err(Error::Closed),
            false => Ok((n == unsafe { PAGE }).then(Vec::new)),
        }
    }

    crate::engine::crash::kept! {
        /// Whoever asks for a page gets it, or that it's over, or it's tried again.
        #[kani::unwind(4)]
        #[kani::stub(Node::with, with)]
        #[kani::stub(Node::over, over)]
        #[kani::stub(Node::no_list, stops_or_not)]
        #[kani::stub(List::raw, raw)]
        #[kani::stub(<PeerId as Same>::eq, is_who)]
        #[kani::stub(<TransferId as Same>::eq, is_same)]
        fn a_page_has_an_answer() {
            any_one();
            let page = kani::any();
            unsafe { (IT, PAGE) = (Some(any()), page) };
            let its = unsafe { (*addr_of_mut!(IT)).as_ref() };
            let has = its.is_some_and(|t| t.list.is_some());
            let said = ManuallyDrop::new(node().page(&kani::any(), ID, page));
            let Ok(said) = &*said else {
                return kani::cover!(true, "it's tried again");
            };
            if let Some(said) = said.first() {
                let question = ServeReq {
                    id: ID,
                    what: What::Page(page),
                };
                assert!(is_answer(&question, said));
                kani::cover!(matches!(said, Msg::List { .. }), "it's sent");
                kani::cover!(matches!(said, Msg::Over { .. }), "it's over");
            }
            // One that ended before this began has no list open, and says that it's over by itself.
            assert!(said.len() == 1 || said.is_empty() && unsafe { ENDS || STOPS || !has });
        }
    }

    // ----- what files are made of --------------------------------------------------

    /// Which bytes were read, if any.
    static mut PART: Option<Range<u64>> = None;

    fn reads_part(
        _: &Source,
        _: &Path,
        bytes: Range<u64>,
        _: bool,
    ) -> io::Result<(Vec<u8>, Option<Seen>)> {
        unsafe { PART = Some(bytes) };
        match kani::any() {
            true => Ok((Vec::new(), None)),
            false => Err(ErrorKind::NotFound.into()),
        }
    }

    /// In place of [`cdc::Cut::bytes`]: they're as long as what was read.
    fn one_cut(_: cdc::Cut, _: &[u8]) -> cdc::Cuts {
        vec![(7, [0; 32])]
    }

    crate::engine::crash::kept! {
        /// Of a file just what was asked for is looked at, and nothing if it's left out.
        #[kani::unwind(4)]
        #[kani::stub(read_source, reads_part)]
        #[kani::stub(crate::cdc::Cut::bytes, one_cut)]
        fn what_was_asked_for_is_cut() {
            any_one();
            let its = one().bytes.clone();
            let s = ManuallyDrop::new(Source {
                of: list::known::its(one().file, its.start..its.end),
                at: kani::any::<bool>().then(PathBuf::new),
                seen: None,
            });
            let (start, end) = (kani::any(), kani::any());
            let made = cuts_of(&s, &(start..end), cdc::How::BySize);
            let made = ManuallyDrop::new(made);
            let part = unsafe { (*addr_of_mut!(PART)).clone() };
            let wanted = its.start.max(start)..its.end.min(end);
            let none = wanted.start >= wanted.end;
            match &*made {
                None => assert!(s.at.is_none() && part.is_none()),
                Some(Err(_)) => assert!(!none),
                Some(Ok((cuts, _))) => {
                    assert!(cuts.len() == usize::from(!none));
                    kani::cover!(none, "nothing of it was asked for");
                    kani::cover!(!none, "some of it was");
                }
            }
            assert!(part.is_none_or(|part| !none && part == wanted));
        }
    }

    crate::engine::crash::kept! {
        /// Whatever comes of a file is kept as that.
        #[kani::unwind(4)]
        fn what_comes_of_a_file_is_kept() {
            any_one();
            each(it_is_kept);
        }
    }

    fn it_is_kept(how: How) {
        let mut it = ManuallyDrop::new(Made {
            good: Vec::with_capacity(1),
            not: Vec::with_capacity(1),
            bad: Vec::with_capacity(1),
        });
        let s = Source {
            of: list::known::its(one().file, 0..0),
            at: None,
            seen: None,
        };
        let read = match how {
            How::Comes(_) => Some(Ok((vec![(7, [0; 32])], None))),
            How::Fails => Some(Err(ErrorKind::NotFound.into())),
            _ => None,
        };
        it.add(s, read, kani::any());
        let all = (it.good.len(), it.bad.len(), it.not.len());
        match how {
            How::Comes(_) => {
                assert!(all == (1, 0, 0) && it.good[0].0 == one().file && it.good[0].1.len() == 1);
                kani::cover!(true, "it's made of something");
            }
            How::Fails => assert!(all == (0, 1, 0) && it.bad[0].0.of.index == one().file),
            _ => {
                let left = it.not[0].files.contains(&one().file) && it.not[0].why == Why::Left;
                assert!(all == (0, 0, 1) && left);
                kani::cover!(true, "it's left out");
            }
        }
    }

    crate::engine::crash::kept! {
        /// What's gone isn't there too, also if it was read just before that. The others are.
        #[kani::unwind(4)]
        fn what_is_gone_is_not_there_too() {
            any_one();
            let mut it = ManuallyDrop::new(Made::default());
            it.good = vec![(one().file, Vec::new(), None)];
            it.not = Vec::with_capacity(1);
            let gone = kani::any()..kani::any();
            it.lose(vec![(gone.clone(), any_why())], kani::any());
            assert!(it.not[0].files == gone);
            assert!(it.good.is_empty() == gone.contains(&one().file));
            kani::cover!(it.good.is_empty(), "it's gone");
            kani::cover!(!it.good.is_empty(), "another one is");
        }
    }

    /// Two files that follow on each other: one that it's about, and the one before or after it. The
    /// first of them may be gone.
    fn made_of(both: bool, nth: u64) {
        any_one();
        let its = one();
        kani::assume(its.file >= nth && its.file + 2 - nth <= its.files);
        let files = its.file - nth..its.file - nth + 2;
        let cuts: [[(u32, Hash); 2]; 2] = [
            [(kani::any(), [0; 32]), (kani::any(), [0; 32])],
            [(kani::any(), [0; 32]), (kani::any(), [0; 32])],
        ];
        let size = cuts.map(|of| of.map(|(len, _)| u64::from(len)));
        // None of them is: see `cdc`.
        let empty = |of: [u64; 2]| of[0] == 0 || of[1] == 0;
        kani::assume(!empty(size[0]) && !empty(size[1]));
        kani::assume(its.bytes.end - its.bytes.start == size[nth as usize].iter().sum::<u64>());
        let mut it = Made::default();
        let second = (files.start + 1, cuts[1].to_vec(), None);
        if both {
            it.good = vec![(files.start, cuts[0].to_vec(), None), second];
        } else {
            it.good = vec![second];
            it.not = vec![Not {
                files: files.start..files.start + 1,
                why: any_why(),
                said: kani::any(),
            }];
        }
        let (cuts, not) = it.said();
        assert!(cuts.len() == if both { 4 } else { 2 });
        let of = Region {
            files,
            bytes: 0..its.all,
        };
        let msg = Msg::Cuts {
            id: ID,
            of: of.clone(),
            cuts,
            not,
        };
        let msg = ManuallyDrop::new(msg);
        let question = ManuallyDrop::new(ServeReq {
            id: ID,
            what: What::Cuts(of),
        });
        assert!(is_answer(&question, &msg));
        kani::cover!(true, "it can get this far");
    }

    macro_rules! made_of {
        ($($name:ident: $both:expr, $nth:expr;)*) => {$(crate::engine::crash::kept! {
            /// Of each of two files it's said what it's made of, in order, or that it can't be had.
            #[kani::unwind(6)]
            #[kani::stub(<TransferId as Same>::eq, is_same)]
            fn $name() {
                made_of($both, $nth);
            }
        })*};
    }

    made_of! {
        what_the_first_is_made_of_is_said: true, 0;
        what_the_second_is_made_of_is_said: true, 1;
        what_the_second_is_made_of_is_said_alone: false, 1;
        that_the_first_is_gone_is_said: false, 0;
    }

    // ----- over which session --------------------------------------------------------

    /// Something they asked for over another session, if it's still waiting there.
    static mut WAITED: Option<ServeReq> = None;

    fn takes_back(_: &Asked, these: impl Fn(&ServeReq) -> bool) -> Vec<ServeReq> {
        let waited = unsafe { (*addr_of_mut!(WAITED)).take() };
        match waited {
            Some(req) if these(&req) => vec![req],
            waited => {
                unsafe { WAITED = waited };
                Vec::new()
            }
        }
    }

    crate::engine::crash::kept! {
        /// What's asked for over another session is taken back from the one where it waited, and
        /// that's said there. Nothing else is, and nothing else is said.
        #[kani::unwind(4)]
        #[kani::stub(Asked::withdraw, takes_back)]
        #[kani::stub(<TransferId as Same>::eq, is_same)]
        fn what_is_taken_back_is_said() {
            any_one();
            let what = match kani::any() {
                true => What::Page(kani::any()),
                false => What::Piece(kani::any()),
            };
            let waits = ServeReq {
                id: TransferId(kani::any()),
                what,
            };
            let at: At = kani::any();
            let asked = matches!(&waits.what, What::Piece(it) if *it == at) && waits.id == ID;
            unsafe { WAITED = Some(waits.clone()) };
            let other = ManuallyDrop::new(Asked::default());
            let said = ManuallyDrop::new(withdrawn(&other, ID, |it| *it == at));
            let still = unsafe { (*addr_of_mut!(WAITED)).is_some() };
            assert!(still != asked && said.is_some() == asked);
            if let Some(said) = &*said {
                assert!(is_answer(&waits, said));
                kani::cover!(true, "it's taken back");
            }
            kani::cover!(!asked, "it waits on");
        }
    }

    /// Whether it was asked for on this session, and what was said on the other one since.
    static mut ADDED: bool = false;
    static mut SAID: u32 = 0;

    fn asks_not(_: &Node, _: &PeerId, _: &TransferId) -> bool {
        false
    }

    fn runs(_: &Node, _: &SessCtx, _: &TransferId) -> Option<bool> {
        Some(true)
    }

    /// One more, on which that waits.
    fn another(_: &Node, _: &SessCtx) -> Vec<(Arc<Asked>, Ctl)> {
        let one = std::mem::MaybeUninit::<(Arc<Asked>, Ctl)>::uninit();
        vec![(Arc::new(Asked::default()), unsafe { one.assume_init().1 })]
    }

    fn says(_: &Ctl, m: Msg) {
        let Msg::Without { what, .. } = &m else {
            unreachable!()
        };
        assert!(what.len() == 1 && what[0] == unsafe { ALL[0] });
        assert!(unsafe { !ADDED }, "they may have it by then");
        unsafe { SAID += 1 };
        std::mem::forget(m);
    }

    fn is_added(_: &Asked, these: impl IntoIterator<Item = (TransferId, What)>) -> Result<()> {
        let mut n = 0;
        for (_, what) in these {
            assert!(matches!(what, What::Piece(at) if at == unsafe { ALL[n] }));
            n += 1;
        }
        unsafe { ADDED = n == 2 };
        Ok(())
    }

    crate::engine::crash::kept! {
        /// All that's asked for waits here from then on, and no longer elsewhere.
        #[kani::unwind(5)]
        #[kani::stub(Node::may_ask, asks_not)]
        #[kani::stub(Node::gives, runs)]
        #[kani::stub(Node::elsewhere, another)]
        #[kani::stub(Asked::withdraw, takes_back)]
        #[kani::stub(Asked::add, is_added)]
        #[kani::stub(Ctl::reply, says)]
        #[kani::stub(<TransferId as Same>::eq, is_same)]
        fn what_is_asked_for_waits_here() {
            any_one();
            let all: [At; 2] = [(kani::any(), 1), (kani::any(), 1)];
            kani::assume(all[0] != all[1]);
            let what = What::Piece(all[0]);
            unsafe {
                ALL = all;
                WAITED = Some(ServeReq { id: ID, what });
            }
            let ctx = std::mem::MaybeUninit::<SessCtx>::uninit();
            let mut ctx = ManuallyDrop::new(unsafe { ctx.assume_init() });
            unsafe { write(&mut ctx.asked, Arc::new(Asked::default())) };
            let done = node().on_get(&ctx, ID, vec![all[0], all[1]]);
            assert!(done.is_ok() && unsafe { ADDED && SAID == 1 });
            assert!(unsafe { (*addr_of_mut!(WAITED)).is_none() });
            kani::cover!(true, "it can get this far");
        }
    }

    // ----- files that can't be read ------------------------------------------------

    fn any_why() -> Why {
        match kani::any() {
            0 => Why::Gone,
            1 => Why::Away,
            2 => Why::Changed,
            _ => Why::Unreadable,
        }
    }

    /// Files that can't be read: all of a folder, or one.
    fn some_held() -> (Range<u64>, Why) {
        let (from, to, why) = (kani::any(), kani::any(), any_why());
        kani::assume(from < to && to <= one().files);
        // A whole folder can only be missing.
        kani::assume(to - from == 1 || matches!(why, Why::Gone | Why::Away));
        (from..to, why)
    }

    /// One that can't read some files, or none.
    fn with_held() -> ManuallyDrop<Transfer> {
        let mut t = any();
        kani::assume(t.sends());
        t.rec.listed = true;
        if kani::any() {
            let (first, why) = some_held();
            if kani::any() {
                let (next, why) = some_held();
                kani::assume(first.end <= next.start);
                t.give.held.insert(next.start, (next.end, why, None));
            }
            t.give.held.insert(first.start, (first.end, why, None));
            t.look_at = kani::any::<bool>().then(whole::now);
        }
        t
    }

    /// Whether it's one of those that can't be read.
    fn is_held(t: &Transfer, file: u64) -> bool {
        let mut is = false;
        for one in t.give.held.each() {
            is |= one.is_some_and(|(from, (to, ..))| (*from..*to).contains(&file));
        }
        is
    }

    /// Each counts once, and they're looked for again: at once, or when it's time.
    fn is_valid(t: &Transfer) {
        let (mut first, mut end) = (true, 0);
        for (from, (to, why, _)) in t.give.held.range(..) {
            assert!(from < to && *to <= one().files);
            assert!(first || end <= *from, "one is there twice");
            assert!(to - from == 1 || matches!(why, Why::Gone | Why::Away));
            kani::cover!(!first, "there are several");
            (first, end) = (false, *to);
        }
        let waits = t.rec.deal.mine.waits;
        let stays = waits.has(Waits::PAUSED) || waits.has(Waits::MODULE);
        if !first && t.is_open() && !t.looking && !stays {
            let now = t.look_at.unwrap_or_else(whole::now);
            assert!(matches!(t.next_step(now), Some(Step::LooksForHeld)));
        }
    }

    /// Whether they're told to ask again.
    fn told(t: &Transfer, before: &Deal) -> bool {
        let last = before.end().is_some() || before.mine.n == u64::MAX;
        last || t.rec.deal.mine.n > before.mine.n
    }

    macro_rules! held {
        ($($(#[$about:meta])* fn $name:ident() $what:block)*) => {$(crate::engine::crash::kept! {
            $(#[$about])*
            #[kani::unwind(5)]
            #[kani::stub(Instant::now, whole::now)]
            #[kani::stub(Ranges::insert, known::insert)]
            fn $name() $what
        })*};
    }

    held! {
        /// Whatever couldn't be read before: those that can't be read now are held once, and if one
        /// isn't any more, they're told to ask again.
        fn what_cannot_be_read_is_held_once() {
            any_one();
            let mut t = with_held();
            let (was, before) = (is_held(&t, one().file), t.rec.deal);
            let (files, why) = some_held();
            t.holds(files.clone(), why, None);
            is_valid(&t);
            let is = is_held(&t, one().file);
            assert!(is || !files.contains(&one().file));
            if was && !is {
                assert!(told(&t, &before));
                kani::cover!(before.end().is_none(), "only some of a folder is missing now");
            }
            kani::cover!(files.end - files.start > 1 && was && is, "all of a folder is missing now");
        }

        /// One that can be read again isn't held any more, nor those that were missing with it, and
        /// they're told to ask again.
        fn what_can_be_read_is_not_held() {
            any_one();
            let mut t = with_held();
            let (was, before, file) = (is_held(&t, one().file), t.rec.deal, kani::any());
            t.reads(file);
            is_valid(&t);
            assert!(!is_held(&t, file));
            let is = is_held(&t, one().file);
            assert!(!is || was);
            if was && !is {
                assert!(told(&t, &before));
                kani::cover!(file != one().file, "it was missing with another one");
            }
            kani::cover!(was && is, "the others still are");
        }

        /// If its user goes on without them, all of them are left out, and none is held.
        fn those_that_are_missing_are_left_out() {
            any_one();
            let mut t = with_held();
            let was = is_held(&t, one().file);
            let left = known::has_file(&t.rec.left);
            t.without_held();
            assert!(!is_held(&t, one().file) && t.give.held.is_empty());
            assert!(known::has_file(&t.rec.left) == (was || left));
            kani::cover!(was, "it's left out");
        }

        /// Those that were looked for are held still, or not any more, or something else is wrong
        /// with them. It's looked again later as long as there are any.
        fn it_is_looked_for_them_again() {
            any_one();
            let mut t = with_held();
            t.looking = true;
            let (was, before) = (is_held(&t, one().file), t.rec.deal);
            let there = kani::any();
            let bad = match kani::any() {
                true => Some(ErrorKind::NotFound.into()),
                false => None,
            };
            let changes = bad.is_some() && !there;
            let s = Source {
                of: list::known::its(kani::any_where(|f| *f < one().files), 0..0),
                at: None,
                seen: None,
            };
            let file = s.of.index;
            let other = ManuallyDrop::new(t.looked_held(vec![s], vec![(there, bad)]));
            assert!(!t.looking && other.len() == usize::from(changes));
            is_valid(&t);
            assert!(!there || !is_held(&t, file));
            if was && !is_held(&t, one().file) || changes {
                assert!(told(&t, &before));
            }
            kani::cover!(changes, "something else is wrong with it");
            kani::cover!(was && there && file == one().file, "it's there");
        }
    }

    /// What's noted is never beyond the end.
    fn noted(_: &mut Ranges, r: Range<u64>) {
        assert!(r.end <= one().all);
        kani::cover!(r.start < r.end, "some is noted");
    }

    crate::engine::crash::kept! {
        /// Whatever they say that they have, and whatever goes out: it's no more than there is.
        #[kani::unwind(4)]
        #[kani::stub(Ranges::note, noted)]
        fn nobody_has_more_than_there_is() {
            any_one();
            let mut t = any();
            if kani::any() {
                t.got(kani::any(), vec![kani::any()..kani::any()]);
                assert!(t.give.got.0 <= one().files && t.give.got.1 <= one().all);
            } else {
                let (at, len): (u64, u32) = kani::any();
                kani::assume(u128::from(at) + u128::from(len) <= one().all.into());
                (t.wire_bytes, t.raw_bytes) = (0, 0);
                t.gave(&[(at, len)], Vec::new(), (1, 1));
            }
        }
    }

    fn folder_of(_: &List, _: &str) -> Result<Range<u64>> {
        match kani::any() {
            true => {
                let files: Range<u64> = kani::any()..kani::any();
                kani::assume(files.start < files.end && files.end <= one().files);
                Ok(files)
            }
            false => Err(Error::Closed),
        }
    }

    fn away_or_not(_: &Drives, _: &Path) -> Option<PathBuf> {
        kani::any::<bool>().then(PathBuf::new)
    }

    fn once(_: &Drives, _: &Path) -> bool {
        kani::any()
    }

    fn unreadable(_: &Path, _: &io::Error) -> String {
        String::new()
    }

    fn unseen(_: &Node, _: &TransferId) {}

    /// Those that were held, as [`Transfer::holds`] was told.
    static mut HOLDS: bool = false;

    fn holds_them(_: &mut Transfer, files: Range<u64>, why: Why, _: Option<String>) {
        assert!(files.start < files.end && files.end <= one().files);
        assert!(files.end - files.start == 1 || matches!(why, Why::Gone | Why::Away));
        unsafe { HOLDS |= files.contains(&one().file) };
    }

    crate::engine::crash::kept! {
        /// Whatever is wrong with a file: it's said of that one, or of all of its folder if that's
        /// missing.
        #[kani::unwind(4)]
        #[kani::stub(Node::with, with)]
        #[kani::stub(Transfer::source_of, somewhere)]
        #[kani::stub(List::folder, folder_of)]
        #[kani::stub(away, away_or_not)]
        #[kani::stub(top, no_folder)]
        #[kani::stub(Drives::away, away_or_not)]
        #[kani::stub(Drives::once, once)]
        #[kani::stub(crate::manifest::unreadable_at, unreadable)]
        #[kani::stub(crate::engine::waiting, at_once)]
        #[kani::stub(std::fmt::format, text)]
        fn what_is_wrong_is_said_of_that_file() {
            any_one();
            unsafe { IT = Some(any()) };
            let s = Source {
                of: list::known::its(one().file, 0..0),
                at: kani::any::<bool>().then(PathBuf::new),
                seen: None,
            };
            let kind = match kani::any() {
                0 => ErrorKind::NotFound,
                1 => ErrorKind::UnexpectedEof,
                _ => ErrorKind::PermissionDenied,
            };
            let node = node_with_drives();
            let (files, why, what) = node.wrong(&ID, s, kind.into());
            std::mem::forget(what);
            assert!(files.contains(&one().file) && files.end <= one().files);
            assert!(why != Why::Left && why != Why::Unsaved);
            let some = files.end - files.start > 1;
            assert!(!some || matches!(why, Why::Gone | Why::Away));
            assert!(why != Why::Changed || kind == ErrorKind::UnexpectedEof);
            kani::cover!(some, "all of its folder is missing");
            kani::cover!(why == Why::Changed, "it was changed");
            kani::cover!(why == Why::Unreadable, "it can't be read");
            kani::cover!(why == Why::Gone, "it's gone for good");
        }
    }

    fn no_folder(_: &Listed) -> &str {
        ""
    }

    fn node_with_drives() -> ManuallyDrop<Node> {
        let node = node();
        let drives = Arc::<std::mem::MaybeUninit<Drives>>::new_uninit();
        let its = addr_of!(node.inner.drives).cast_mut();
        unsafe { write(its.cast(), drives) };
        node
    }

    /// In place of [`Node::wrong`]: what's proven of it.
    fn wrong(
        _: &Node,
        _: &TransferId,
        s: Source,
        e: io::Error,
    ) -> (Range<u64>, Why, Option<String>) {
        let (files, why) = some_held();
        kani::assume(files.contains(&s.of.index));
        std::mem::forget((s, e));
        (files, why, None)
    }

    crate::engine::crash::kept! {
        /// Of each of two files that can't be read it's said why, and it's held.
        #[kani::unwind(4)]
        #[kani::stub(Node::deals, deals_or_gone)]
        #[kani::stub(Node::emit_update, unseen)]
        #[kani::stub(Node::wrong, wrong)]
        #[kani::stub(Transfer::holds, holds_them)]
        fn each_that_cannot_be_read_is_said_to_be() {
            any_one();
            unsafe { IT = Some(any()) };
            let from = |file: u64| Source {
                of: list::known::its(file, 0..0),
                at: None,
                seen: None,
            };
            let (other, first): (u64, bool) = (kani::any_where(|f| *f < one().files), kani::any());
            let (a, b) = if first {
                (one().file, other)
            } else {
                (other, one().file)
            };
            let bad = vec![
                (from(a), ErrorKind::NotFound.into()),
                (from(b), ErrorKind::NotFound.into()),
            ];
            let said = ManuallyDrop::new(node().cannot(&ID, bad));
            let mut is = false;
            for n in 0..said.len() {
                let (files, why) = &said[n];
                assert!(files.end <= one().files && *why != Why::Left && *why != Why::Unsaved);
                is |= files.contains(&one().file);
            }
            assert!(is, "nothing is said of it");
            kani::cover!(said.len() == 1, "all of their folder is missing");
            kani::cover!(said.len() == 2, "each by itself");
            kani::cover!(unsafe { HOLDS }, "it's held");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MemNetwork;

    /// First a whole folder isn't there, then only one file in it, then the folder again: each file
    /// counts once, and they ask again for those that may be back.
    #[test]
    fn what_cannot_be_read_counts_once() {
        let rec = Record::new(TransferId([0; 16]), PeerId([0; 32]), Deal::give());
        let mut t = Transfer::new(rec, &Drives::default());
        t.holds(0..5, Why::Away, None);
        let before = t.rec.deal.mine.n;
        t.holds(3..4, Why::Changed, None);
        assert_eq!(t.give.held, [(3, (4, Why::Changed, None))].into());
        assert!(t.rec.deal.mine.n > before);
        t.holds(0..5, Why::Away, None);
        assert_eq!(t.give.held, [(0, (5, Why::Away, None))].into());
    }

    /// Of a file that opens but can't be read they ask again and again: less and less often, until
    /// some of it was read.
    #[test]
    fn what_opens_but_cannot_be_read_is_tried_less_often() {
        let rec = Record::new(TransferId([0; 16]), PeerId([0; 32]), Deal::give());
        let mut t = Transfer::new(rec, &Drives::default());
        let entry = list::Entry {
            path: String::new(),
            size: 1,
            mtime: None,
            mode: None,
        };
        let of = Listed {
            index: 3,
            start: 0,
            entry,
        };
        let of = Source {
            of,
            at: None,
            seen: None,
        };
        let mut before = Duration::ZERO;
        for _ in 0..4 {
            t.holds(3..4, Why::Away, None);
            let gap = t.look_at.unwrap() - Instant::now();
            assert!(gap > before * 3 / 2, "{gap:?} after {before:?}");
            before = gap;
            t.looked_held(vec![of.clone()], vec![(true, None)]);
            assert!(t.give.held.is_empty());
        }
        t.holds(3..4, Why::Away, None);
        t.gave(&[], vec![(3, None)], (0, 0));
        assert!(t.give.held.is_empty() && t.looked == 0);
    }

    /// What they asked for just before FileShare is closed here isn't over: they go on with it later.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nothing_is_over_only_because_this_ends() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = NodeConfig::new(dir.path().join("state"), dir.path().join("got"));
        let net = Arc::new(MemNetwork::new().transport("ann"));
        let ann = NodeBuilder::new(Identity::generate(), cfg).transport(net);
        let ann = ann.start().await.unwrap();
        let (bob, asked) = (PeerId([1; 32]), Asked::default());
        for ends in [false, true] {
            if ends {
                ann.shutdown();
            }
            let (id, what) = (TransferId([0; 16]), What::Page(0));
            let served = ann.serve(bob, ServeReq { id, what }, &asked).await;
            assert_eq!(served.said.is_empty(), ends);
        }
    }
}
