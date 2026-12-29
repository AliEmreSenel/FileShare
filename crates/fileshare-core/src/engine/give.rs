//! Sending: lists what was picked, says what files are made of, and reads what's asked for. Which
//! of it the other side has is up to them to know.

use super::{
    asked::{Asked, ServeReq, What},
    change::SourceFile,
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
            self.looked = 0;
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

    fn sends_to(&self, peer: &PeerId) -> bool {
        self.sends() && self.rec.peer == *peer && self.rec.listed
    }

    /// This one can be read. If it's one of those that couldn't be, they're to ask again.
    fn reads(&mut self, file: u64) {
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
        let st = self.inner.st.lock().unwrap();
        let t = st.transfers.get(id).filter(|t| t.sends_to(&ctx.peer));
        if t.is_none() {
            let over = self.over(&st, &ctx.peer, id).into_iter();
            over.for_each(|m| ctx.ctl.reply(m));
        }
        Some(t?.is_moving())
    }

    /// What to say of one that isn't there. While all of this ends none is, but they go on later.
    fn over(&self, st: &State, peer: &PeerId, id: &TransferId) -> Option<Msg> {
        let (id, how) = (*id, st.how_it_ended(peer, id));
        (!self.is_shut_down()).then_some(Msg::Over { id, how })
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
        let st = self.inner.st.lock().unwrap();
        let Some(t) = st.transfers.get(&id).filter(|t| t.sends_to(peer)) else {
            return Ok(self.over(&st, peer, &id).into_iter().collect());
        };
        let data = t.list.as_ref().and_then(|list| list.raw(page).transpose());
        drop(st);
        match data {
            Some(Ok(data)) => Ok(vec![Msg::List { id, page, data }]),
            Some(Err(e)) => self.no_list(&id, e).map(|()| Vec::new()),
            None => Ok(Vec::new()),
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
        let elsewhere: Vec<_> = {
            let st = self.inner.st.lock().unwrap();
            let others = st.sessions(&ctx.peer).iter().filter(|s| s.id != ctx.sid);
            others.map(|s| (s.asked.clone(), s.ctl.clone())).collect()
        };
        // Over another path it was too slow for them, if only for our limits. That's said there: if
        // this one comes late, that's where they wait for it by now.
        if !elsewhere.is_empty() {
            let these: HashSet<_> = what.iter().copied().collect();
            for (other, ctl) in elsewhere {
                let gone = other.withdraw(|req| {
                    req.id == id && matches!(&req.what, What::Piece(at) if these.contains(at))
                });
                let gone = gone.into_iter().filter_map(|req| match req.what {
                    What::Piece(at) => Some(at),
                    _ => None,
                });
                let (what, not) = (Vec::from_iter(gone), Vec::new());
                if !what.is_empty() {
                    ctl.reply(Msg::Without { id, what, not });
                }
            }
        }
        let all = what.into_iter().map(|at| (id, What::Piece(at)));
        ctx.asked.add(all)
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
            t.give.got = (got.0.min(t.rec.files), got.1.min(t.rec.bytes));
            for r in new {
                t.give.acked.note(r.start..r.end.min(t.rec.bytes));
            }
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
            What::Piece(at) => return self.pieces(peer, id, *at, asked).await,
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
        let sources = self.with(&id, |t| {
            let list = t
                .list
                .as_ref()
                .filter(|_| t.is_moving() && t.sends_to(&peer))?;
            let files = list.some(of.files.clone(), usize::MAX);
            // If something couldn't be read, it's looked at.
            let common = t.rec.common.filter(|_| t.give.held.is_empty());
            Some(files.map(|files| (t.rec.deal.mine.n, t.sources(files), common)))
        });
        let (said, sources, common) = match sources.flatten() {
            Some(Ok(all)) => all,
            Some(Err(e)) => return self.no_list(&id, e).map(|()| Default::default()),
            None => return Ok(Default::default()),
        };
        let (how, seen) = (self.inner.cfg.cut, Mutex::new(Vec::new()));
        let read = || {
            fsio::as_it_waits(&sources, |s| {
                let bytes = s.of.bytes();
                let bytes = bytes.start.max(of.bytes.start)..bytes.end.min(of.bytes.end);
                let at = s.at.as_ref()?;
                if bytes.is_empty() {
                    return Some(Ok(cdc::Cuts::new()));
                }
                let read = read_source(s, at, bytes, false);
                Some(read.map(|(data, now)| {
                    seen.lock()
                        .unwrap()
                        .extend(now.map(|now| (s.of.index, now)));
                    how.cut(s.of.entry.size).bytes(&data)
                }))
            })
        };
        let mut mine = None;
        if let Some(common) = common {
            let same = (common, of.clone());
            let same = self.inner.known.lock().unwrap().of(same);
            let all = waiting(|| {
                same.get_or_init(|| {
                    let read = mine.insert(read()).iter();
                    let all = read.map(|r| r.as_ref()?.as_ref().ok());
                    let all: Option<Vec<_>> = all.collect();
                    all.map(|all| all.into_iter().flatten().copied().collect())
                })
            });
            if let Some(all) = all.as_ref().filter(|_| mine.is_none()) {
                return Ok((all.clone(), Vec::new()));
            }
        }
        let read = mine.unwrap_or_else(|| waiting(read));
        let (mut good, mut not, mut bad) = (Vec::new(), Vec::new(), Vec::new());
        for (s, read) in sources.into_iter().zip(read) {
            match read {
                None => note(&mut not, s.of.index..s.of.index + 1, (Why::Left, said)),
                Some(Ok(some)) => good.push((s.of.index, some)),
                Some(Err(e)) => bad.push((s, e)),
            }
        }
        let gone = self.cannot(&id, bad);
        // Those that were just read may be gone too, with all of their folder.
        good.retain(|(file, _)| !gone.iter().any(|(files, _)| files.contains(file)));
        self.deals(&id, |t| {
            good.iter().for_each(|(file, _)| t.reads(*file));
            for (file, now) in seen.into_inner().unwrap() {
                t.give.seen.entry(file).or_insert(now);
            }
        });
        for (files, why) in gone {
            note(&mut not, files, (why, said));
        }
        let cuts = good.into_iter().flat_map(|(_, cuts)| cuts);
        Ok((cuts.collect(), not))
    }

    /// These can't be read right now. What to say of that.
    fn cannot(&self, id: &TransferId, bad: Vec<(Source, io::Error)>) -> Vec<(Range<u64>, Why)> {
        if bad.is_empty() {
            return Vec::new();
        }
        let drives = self.with(id, |t| t.get.staging.drives.clone());
        let drives = drives.unwrap_or_default();
        let mut all: Vec<(Range<u64>, Why, Option<String>)> = Vec::new();
        for (s, e) in bad {
            let index = s.of.index;
            if all.iter().any(|(files, ..)| files.contains(&index)) {
                continue;
            }
            // If all that was picked isn't there, that needn't be found out for each.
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
            all.push((files, why, what));
        }
        self.deals(id, |t| {
            for (files, why, what) in &all {
                t.holds(files.clone(), *why, what.clone());
            }
        });
        self.emit_update(id);
        let said = all.into_iter().map(|(files, why, _)| (files, why));
        said.collect()
    }

    /// The piece that was asked for, and maybe more with it.
    async fn pieces(
        &self,
        peer: PeerId,
        id: TransferId,
        first: At,
        asked: &Asked,
    ) -> Result<Served> {
        let mut out = Served::default();
        let mut without = |what: Vec<At>, not| {
            if !what.is_empty() {
                out.said.push(Msg::Without { id, what, not });
            }
        };
        let chain = match self.chain(&id).await {
            Ok(chain) => chain,
            Err(e) => {
                self.lacks(&id, e);
                without(vec![first], Vec::new());
                return Ok(out);
            }
        };
        let alone = !chain.iter().all(|c| c.name() == ZSTD);
        let of = |at: &At| {
            let of = self.with(&id, |t| {
                let list = t
                    .list
                    .as_ref()
                    .filter(|_| t.is_moving() && t.sends_to(&peer))?;
                let of = (at.0 < list.bytes()).then(|| list.at(at.0))?;
                let fits = |of: &Listed| at.0 + u64::from(at.1) <= of.bytes().end;
                Some(of.map(|of| fits(&of).then(|| t.sources(vec![of]).pop()).flatten()))
            });
            match of.flatten() {
                Some(Err(e)) => self.no_list(&id, e).map(|()| None),
                of => Ok(of.transpose()?.flatten()),
            }
        };
        let said = self.with(&id, |t| t.rec.deal.mine.n).unwrap_or(0);
        let Some(source) = of(&first)? else {
            without(vec![first], Vec::new());
            return Ok(out);
        };
        let mut all = vec![(first, source)];
        if !alone {
            // Those of long files go with others of the same: how they do is known of each.
            let long = |s: &Source| (s.of.entry.size > LONG).then_some(s.of.index);
            let which = long(&all[0].1);
            for at in self.together(&peer, &id, first, asked) {
                match of(&at) {
                    Ok(Some(s)) if long(&s) == which => all.push((at, s)),
                    _ => _ = asked.add([(id, What::Piece(at))]),
                }
            }
        }
        let read = waiting(|| {
            fsio::as_it_waits(&all, |(at, s)| {
                let from = s.at.as_ref()?;
                Some(read_source(s, from, at.0..at.0 + u64::from(at.1), true))
            })
        });
        let (mut what, mut data, mut worth) = (Vec::new(), Vec::new(), true);
        let (mut bad, mut lost, mut left) = (Vec::new(), Vec::new(), Vec::new());
        let mut name = String::new();
        let mut good: Vec<(u64, Option<Seen>)> = Vec::new();
        for ((at, s), read) in all.into_iter().zip(read) {
            match read {
                None => {
                    lost.push(at);
                    note(&mut left, s.of.index..s.of.index + 1, (Why::Left, said));
                }
                Some(Ok((some, seen))) => {
                    what.push(at);
                    data.extend(some);
                    worth &= seen.is_none_or(|seen| seen.worth != Some(false));
                    good.push((s.of.index, seen));
                    name = s.of.entry.path;
                }
                Some(Err(e)) => {
                    lost.push(at);
                    bad.push((s, e));
                }
            }
        }
        for (files, why) in self.cannot(&id, bad) {
            note(&mut left, files, (why, said));
        }
        without(lost, left);
        if what.is_empty() {
            return Ok(out);
        }
        let raw = data.len();
        let packed = match alone {
            false => {
                let small = (worth && !chain.is_empty()).then(|| change::smaller(&data));
                Ok(match small.and_then(|small| small.ok().flatten()) {
                    Some(small) => (small, vec![ZSTD.to_string()]),
                    None => (data, Vec::new()),
                })
            }
            true => {
                let piece = Piece {
                    id,
                    file: good[0].0,
                    index: what[0].0,
                    name,
                };
                change::pack(&chain, &piece, data, worth).await
            }
        };
        let (data, by) = match packed {
            Ok(packed) => packed,
            Err(e) => {
                self.lacks(&id, e);
                let not = Vec::new();
                out.said.push(Msg::Without { id, what, not });
                return Ok(out);
            }
        };
        let wire = data.len() as u64;
        self.deals(&id, |t| {
            for (at, len) in &what {
                t.give.sent.note(*at..*at + u64::from(*len));
            }
            for (file, seen) in good {
                t.reads(file);
                t.give.seen.extend(seen.map(|seen| (file, seen)));
            }
            // Those that come next are known again soon.
            if t.give.seen.len() > 1024 {
                t.give.seen.clear();
            }
            t.wire_bytes += wire;
            t.raw_bytes += raw as u64;
        });
        out.pieces = Some((Msg::Pieces { id, what, by, data }, wire));
        Ok(out)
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
        let (next, waiting) = asked.waiting(id, MAX_RANGES - 1);
        let (theirs, its) = {
            let st = self.inner.st.lock().unwrap();
            let theirs = st.peers.get(peer).and_then(|p| p.limits.upload);
            (theirs, st.transfers.get(id).and_then(|t| t.rec.rate_limit))
        };
        let limit = [self.inner.policy.limits().upload, theirs, its];
        let limit = limit.into_iter().flatten().min();
        let limit = limit.map_or(usize::MAX, |l| l as usize);
        let sum: usize = next.iter().map(|at| at.1 as usize).sum();
        let all = sum / next.len().max(1) * waiting;
        let mut size = first.1 as usize;
        let room = ((size + all) / 4).max(64 << 10);
        let room = room.min(self.inner.cfg.together).min(limit);
        let fits = next.into_iter().take_while(|at| {
            size += at.1 as usize;
            size <= room
        });
        asked.take(id, fits.collect())
    }

    /// A module doesn't do what it has to.
    pub(super) fn lacks(&self, id: &TransferId, e: Error) {
        self.deals(id, |t| {
            if t.is_open() {
                t.rec.why = Some(format!("{e}."));
                t.rec.deal.wait(Waits::MODULE, true);
                t.look_later();
            }
        });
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
        let mut other = Vec::new();
        self.deals(&id, |t| {
            t.looking = false;
            for ((s, _), (there, bad)) in some.into_iter().zip(there) {
                match bad {
                    _ if there => t.reads(s.of.index),
                    Some(bad) => other.push((s, bad)),
                    None => {}
                }
            }
            if !other.is_empty() {
                t.rec.deal.again();
            }
            match t.give.held.is_empty() {
                true => t.looked = 0,
                false => t.look_later(),
            }
        });
        self.cannot(&id, other);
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
            let at = getrandom::u64().unwrap_or(0) % (size / BLOCK) * BLOCK;
            worth |= matches!(change::smaller(&read(at, BLOCK)?), Ok(Some(_)));
            if worth {
                break;
            }
        }
        seen.worth = Some(worth);
    }
    Ok((data, seen))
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
