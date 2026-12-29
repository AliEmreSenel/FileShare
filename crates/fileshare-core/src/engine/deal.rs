//! A transfer as this device has it: what's said of it to the other one, by the [`rules`], and what
//! its user can do with it. How files are sent is in [`give`](super::give), and how they're received
//! in [`take`](super::take).

#[cfg(kani)]
use super::small::{HashMap, HashSet};
use super::{
    change::Changer,
    get::{Choice, Get},
    give::Give,
    limits::Bucket,
    line::{Line, OnTheWay},
    list::{Entry, List, Listed},
    ranges::Ranges,
    rules::{Answer, Deal, End, Said, Says, Waits, Wanted},
    shares::Swarm,
    staged::Staging,
    *,
};
use crate::{
    store::{now_secs, Record},
    wire::Region,
};

/// Whether what was received so far is there, in a folder of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(super) enum Folder {
    /// Nobody has looked since the start, or since what's known of it could be wrong.
    #[default]
    New,
    There,
    /// Something's wrong with it, and it has to be looked at.
    Unknown,
}

/// That it was asked what some files are made of: on which session, when, and how long it had been
/// waited for by then on others.
#[derive(Clone, Copy, Debug)]
pub(super) struct Question {
    pub sess: u64,
    pub at: Instant,
    pub waited: Duration,
}

/// A transfer. What isn't in its [`Record`] is gone with the program.
pub(super) struct Transfer {
    pub rec: Record,
    /// Nothing of one that's over, or that isn't listed yet.
    pub list: Option<List>,
    /// Receiver: so many pages the list has, how many were asked for, and on which session, where
    /// the last one came or was asked for then.
    pub pages: u64,
    pub pages_asked: u64,
    pub page_from: Option<(u64, Instant)>,
    /// Sender: what's going on with what it sends.
    pub give: Give,
    /// Receiver: what's here and what isn't.
    pub get: Get,
    pub folder: Folder,
    /// Someone is looking at it, or at what's to be sent.
    pub looking: bool,
    /// When to look the next time, and how often it was of no use.
    pub look_at: Option<Instant>,
    pub looked: u32,
    /// Receiver: what it asked for, until it comes, and until it's written.
    pub regions: HashMap<Region, Question>,
    pub inflight: OnTheWay,
    pub line: Line,
    /// Receiver: what's here is being made safe and put in its place.
    pub keeping: bool,
    /// Receiver: some of the last one is to be told.
    pub news: Ranges,
    /// What was asked for last didn't come. If there's a limit, one piece at a time is enough until
    /// something does.
    pub stalls: bool,
    /// Receiver: when it last asked for something, and how much that was in all while there was a
    /// limit for all downloads.
    pub turn: Option<Instant>,
    pub had: u64,
    pub bucket: Bucket,
    /// Bytes on the wire, and the same as they are in the files.
    pub wire_bytes: u64,
    pub raw_bytes: u64,
    /// Receiver: what didn't have to come.
    pub copied: Ranges,
    pub last_progress: Option<Instant>,
    /// More is there by now than was said then.
    pub untold: bool,
    /// What's saved of it isn't what's so.
    pub stale: bool,
    pub save_at: Option<Instant>,
    /// Sender: what changes its pieces, once that's agreed on. How often that had to be done anew,
    /// and whether it's being done.
    pub chain: Option<Vec<Arc<dyn Changer>>>,
    pub anew: u64,
    pub agreeing: bool,
    /// Receiver: the changers that were told of it, and one of them is being told.
    pub begun: HashSet<String>,
    pub begins: Arc<tokio::sync::Mutex<()>>,
    /// Receiver: modules are being told what came, and how often they were.
    pub handing: bool,
    pub handed: u8,
    /// Sender: it's being sent once more.
    pub resent: bool,
    /// Receiver: it was ended, and what's done of it is to be deleted.
    pub unwanted: bool,
    /// Receiver: it's to go on although the folder it's for isn't there any more.
    pub anyway: bool,
    /// Others are sent the same.
    pub swarm: Option<Box<Swarm>>,
}

impl Transfer {
    pub fn new(rec: Record, drives: &Drives) -> Self {
        let staging = Staging::on(&drives.only(&rec.drives));
        staging.made.store(rec.staged, Ordering::SeqCst);
        staging.there.store(rec.there, Ordering::SeqCst);
        Self {
            rec,
            list: None,
            pages: 0,
            pages_asked: 0,
            page_from: None,
            give: Give::default(),
            get: Get::new(Default::default(), staging),
            folder: Folder::default(),
            looking: false,
            look_at: None,
            looked: 0,
            regions: HashMap::new(),
            inflight: OnTheWay::default(),
            line: Line::default(),
            keeping: false,
            news: Ranges::default(),
            stalls: false,
            turn: None,
            had: 0,
            bucket: Bucket::default(),
            wire_bytes: 0,
            raw_bytes: 0,
            copied: Ranges::default(),
            last_progress: None,
            untold: false,
            stale: false,
            save_at: None,
            chain: None,
            anew: 0,
            agreeing: false,
            begun: HashSet::new(),
            begins: Arc::default(),
            handing: false,
            handed: 0,
            resent: false,
            unwanted: false,
            anyway: false,
            swarm: None,
        }
    }

    /// One that was saved.
    pub fn restore(mut rec: Record, store: &FsStore, drives: &Drives) -> Self {
        // Saved paths may name the app's container before an update (iOS).
        rec.paths = rec.paths.into_iter().map(fsio::relocated).collect();
        rec.dest = rec.dest.map(fsio::relocated);
        for at in rec.real.values_mut() {
            at.0 = fsio::relocated(std::mem::take(&mut at.0));
        }
        let mut t = Self::new(rec, drives);
        if let Err(e) = t.read(store) {
            tracing::warn!("transfer {}: {e}", t.rec.id);
            if t.is_open() {
                t.rec.why = Some(format!("What was saved of it can't be read: {e}."));
                t.rec.deal.say(Says::Stops);
                t.stale = true;
            }
        }
        t
    }

    fn read(&mut self, store: &FsStore) -> Result<()> {
        let mut got = store.load_got(&self.rec.id)?;
        for at in got.names.values_mut().chain(got.moving.values_mut()) {
            at.0 = fsio::relocated(std::mem::take(&mut at.0));
        }
        self.get = Get::new(got, self.get.staging.clone());
        // A sender makes a new one, if it wasn't done.
        if !self.is_open() || self.sends() && !self.rec.listed {
            return Ok(());
        }
        let files = self.rec.listed.then_some(self.rec.files);
        let list = List::open(store.list(&self.rec.id), files)?;
        self.pages = self.rec.pages;
        if !self.sends() {
            self.get.starts_over(&list)?;
            self.get.changed = false;
        }
        self.list = Some(list);
        Ok(())
    }

    pub fn sends(&self) -> bool {
        self.rec.deal.sends
    }

    pub fn role(&self) -> Role {
        match self.sends() {
            true => Role::Sender,
            false => Role::Receiver,
        }
    }

    pub fn is_open(&self) -> bool {
        self.rec.deal.end().is_none()
    }

    /// Its user has yet to say whether they want it.
    pub fn is_offer(&self) -> bool {
        !self.sends() && self.is_open() && self.rec.deal.mine.says == Says::Thinks
    }

    /// It's wanted here, and isn't all there.
    pub fn takes(&self) -> bool {
        !self.sends() && self.is_open() && self.rec.deal.mine.says == Says::Takes
    }

    /// Nothing is to be done about it any more.
    pub fn is_over(&self) -> bool {
        let owes = !self.rec.deal.settled() || !self.rec.owed.is_empty() || self.stale;
        !self.is_open() && !owes && !self.keeping
    }

    /// Only what's shown of it is needed from here on.
    pub fn let_go(&mut self) {
        let was = std::mem::take(&mut self.get);
        self.get = Get::new(was.got, was.staging);
        self.get.here = was.here;
        self.list = None;
        let was = std::mem::take(&mut self.give);
        self.give.acked = was.acked;
        self.regions = HashMap::new();
        self.inflight = OnTheWay::default();
        if let Some(s) = &mut self.swarm {
            s.over();
        }
    }

    pub fn is_moving(&self) -> bool {
        self.rec.deal.runs()
    }

    /// Sender: they haven't said anything of it yet.
    pub fn is_unheard(&self) -> bool {
        self.sends() && self.is_open() && self.rec.deal.theirs.n == 0
    }

    pub fn wants_connection(&self) -> bool {
        let Deal { mine, heard, .. } = self.rec.deal;
        if !self.is_open() {
            // They have to know, but nobody looks for them for ever.
            return !self.rec.deal.settled() && now_secs() < self.rec.updated_at + TELL_FOR;
        }
        let waits = mine.waits.any() || self.is_offer();
        // There will be something to send: they can be connected by then.
        heard < mine.n && (self.rec.listed || !self.sends()) || !waits
    }

    /// The other device's word for it, as long as they don't know this one's.
    pub fn status(&self) -> Status {
        let deal = &self.rec.deal;
        let reason = || self.rec.why.clone().unwrap_or_default();
        match deal.end() {
            Some(End::Complete) => Status::Completed,
            Some(End::Declined) => Status::Rejected { reason: reason() },
            Some(End::Cancelled) => Status::Cancelled {
                by_local: deal.mine.says == Says::Stops,
                reason: reason(),
            },
            None if self.is_offer() => Status::AwaitingDecision,
            None if self.takes() || deal.theirs.says == Says::Takes => Status::Active,
            None => Status::Offered,
        }
    }

    /// Where we are with it, to say on a connection.
    fn words(&self) -> Option<Msg> {
        let Record { id, deal, .. } = &self.rec;
        if !self.sends() || deal.theirs.n > 0 || !self.is_open() {
            let (id, said, heard) = (*id, deal.mine, deal.theirs.n);
            return Some(Msg::Say { id, said, heard });
        }
        let list = self.list.as_ref().filter(|_| self.rec.listed)?;
        Some(Msg::Offer {
            id: *id,
            said: deal.mine,
            note: self.rec.note.clone(),
            share: self
                .rec
                .share
                .as_ref()
                .zip(self.rec.common)
                .map(|(s, id)| Share {
                    id,
                    with: s.with.clone(),
                }),
            pages: list.pages(),
            // They'd decline one without. The next time, then.
            page: list.raw(0).ok()??,
        })
    }

    /// All there is to say when they've just come.
    pub fn greeting(&self) -> Vec<Msg> {
        let mut all = Vec::from_iter(self.words());
        if self.takes() {
            let new = self.get.here.iter().collect::<Vec<_>>();
            all.extend(self.tells_got(&new));
        }
        all
    }

    /// So much is here by now.
    pub fn tells_got(&self, new: &[std::ops::Range<u64>]) -> Vec<Msg> {
        let some = new.chunks(crate::wire::MAX_RANGES);
        let one = |new: &[std::ops::Range<u64>]| Msg::Got {
            id: self.rec.id,
            files: self.get.files(),
            bytes: self.get.bytes(),
            new: new.to_vec(),
        };
        some.map(one).collect()
    }

    pub fn save(&mut self, store: &FsStore) -> Result<()> {
        if self.get.changed {
            store.save_got(&self.rec.id, &self.get.got)?;
            self.get.changed = false;
        }
        self.rec.done = self.done();
        let staging = &self.get.staging;
        let made = staging.made.load(Ordering::SeqCst);
        self.rec.staged |= made;
        self.rec.there |= made;
        let saved = store.save(&self.rec);
        self.stale = saved.is_err();
        self.save_at = Some(Instant::now() + Duration::from_secs(2));
        saved
    }

    /// FileShare ends: what's here is to stay.
    pub fn close(&mut self, store: &FsStore) {
        while self.keeps_more() {}
        let _ = self.save(store);
    }

    /// Make some of that safe. False if that's all, or it can't be. Or if someone is still at it: the
    /// disk may have said only to them that some of it is lost.
    pub(super) fn keeps_more(&mut self) -> bool {
        let there = self.folder == Folder::There && !self.keeping;
        let dir = self.staging_dir().filter(|_| there);
        let (Some(dir), Some(list)) = (dir, &self.list) else {
            return false;
        };
        let some = self.get.unsafe_ones((true, false), 0, &dir);
        // What's noted is about files that have to be known then.
        if some.is_empty() || !self.rec.listed && list::sync(list.path()).is_err() {
            return false;
        }
        let kept = self.get.kept(super::staged::keep(some), list);
        kept.is_ok_and(|secured| secured.failed.is_none())
    }

    /// How many files and bytes are there, of those that are wanted.
    pub fn done(&self) -> (u64, u64) {
        let ended = self.rec.deal.end();
        match self.sends() {
            _ if self.list.is_none() => self.rec.done,
            true if ended == Some(End::Complete) => {
                let Wanted {
                    files,
                    bytes,
                    without,
                } = self.wanted();
                (files.saturating_sub(without), bytes)
            }
            true => self.give.got,
            false => (self.get.files(), self.get.bytes()),
        }
    }

    /// How many bytes are still to come.
    pub fn left(&self) -> u64 {
        self.wanted().bytes.saturating_sub(self.done().1)
    }

    /// How much the receiver wants, or could.
    pub fn wanted(&self) -> Wanted {
        let theirs = match self.sends() {
            true => self.rec.deal.theirs,
            false => self.rec.deal.mine,
        };
        match theirs.wanted == Wanted::default() {
            false => theirs.wanted,
            true => Wanted {
                files: self.rec.files,
                bytes: self.rec.bytes,
                without: 0,
            },
        }
    }

    /// Its folder for what isn't done yet.
    pub fn staging_dir(&self) -> Option<PathBuf> {
        let name = format!(".fileshare-{}", self.rec.id);
        self.rec.dest.as_ref().map(|d| d.join(name))
    }

    /// Those don't come any more, as the session is gone: they can be asked for again.
    pub fn nothing_comes(&mut self, is: impl Fn(u64) -> bool) {
        let get = &mut self.get;
        self.inflight.gives_up(|at, of| {
            let gone = is(of.sess);
            if gone && get.pieces.place(*at) == Some(get::Where::Asked) {
                get.pieces.put(*at, get::Where::Todo);
            }
            gone
        });
        if self.page_from.is_some_and(|(on, _)| is(on)) {
            self.page_from = None;
        }
        if let Some(list) = &self.list {
            self.regions.retain(|region, asked| {
                let gone = is(asked.sess);
                if gone {
                    get.unseek(region, list);
                }
                !gone
            });
        }
    }

    /// Its user wants it, or only some of its files, and all of it in this folder.
    pub(super) fn accepts(
        &mut self,
        files: Option<&Ranges>,
        dest: PathBuf,
        there: bool,
        drives: &Arc<Drives>,
    ) -> Result<()> {
        if !self.is_offer() {
            return Err(Error::Other(
                "This offer was already answered (accepted, declined or withdrawn).".into(),
            ));
        }
        let mut skip = Ranges::default();
        if let Some(files) = files {
            skip.insert(0..self.rec.files);
            files.iter().for_each(|r| skip.remove(r));
            if skip.count() == self.rec.files {
                return Err(Error::Other("Pick at least one file to accept.".into()));
            }
        }
        self.rec.drives = drives.waited();
        self.get.staging = Staging::on(drives);
        self.get.staging.there.store(there, Ordering::SeqCst);
        (self.rec.dest, self.rec.there) = (Some(dest), there);
        // Nothing can be wrong with what isn't there.
        self.folder = Folder::There;
        self.choose(Choice {
            skip,
            ..Choice::default()
        })?;
        self.rec.deal.say(Says::Takes);
        Ok(())
    }

    /// Its user ends it. What's to be deleted, if they want that.
    pub(super) fn cancels(&mut self, delete: bool) -> Result<Vec<(Listed, PathBuf)>> {
        if !self.is_open() {
            return Err(Error::Other("This transfer is already over.".into()));
        }
        let there = if delete { self.placed_at() } else { Vec::new() };
        self.unwanted = delete;
        if delete {
            self.get.forget_placed();
        }
        self.rec.why = None;
        self.rec.deal.say(Says::Stops);
        if self.sends() && self.rec.deal.theirs.n == 0 && !self.rec.listed {
            // Nobody has heard of it.
            self.rec.deal.over(None);
        }
        Ok(there)
    }

    /// It's over: nothing more is asked for or written, and none of it is open.
    pub(super) fn ends(&mut self) {
        self.stops();
        self.untold = false;
        self.get.open.values_mut().for_each(|open| open.close());
    }

    /// Ask again for what couldn't be had.
    pub fn tries_all(&mut self) {
        self.get.unhold();
        self.rec.deal.wait(Waits::FILES, false);
    }

    /// Look at what's wrong with it, the later the more often it was of no use.
    pub fn look_later(&mut self) {
        // To see if there's room again something is written: that's not done as often.
        let most = if self.rec.deal.mine.waits.has(Waits::FULL) {
            5
        } else {
            3
        };
        let gap = Duration::from_secs(2 << self.looked.min(most));
        self.looked += 1;
        self.look_at = Some(Instant::now() + gap);
    }

    pub fn look_now(&mut self) {
        self.looked = 0;
        self.look_at = Some(Instant::now());
    }
}

/// The first of its files, for lists and events.
pub(super) fn first_of(list: &List) -> Result<Vec<Entry>> {
    let some = list.some(0..FIRST_FILES as u64, FIRST_FILES)?;
    Ok(some.into_iter().map(|f| f.entry).collect())
}

/// One of them may be about to die.
pub(super) fn say_on_each(sessions: &[Sess], all: &[Msg]) {
    for s in sessions.iter().filter(|s| s.feats.said_hello()) {
        all.iter().for_each(|m| s.ctl.send(m.clone()));
    }
}

impl State {
    /// Say where we are with a transfer, on every connection.
    pub fn say(&mut self, id: &TransferId) {
        let Some(t) = self.transfers.get_mut(id) else {
            return;
        };
        // What it's about comes first.
        let new: Vec<_> = std::mem::take(&mut t.news).iter().collect();
        let mut all = t.tells_got(&new);
        all.extend(t.words());
        let sessions = self.sessions.get(&t.rec.peer);
        say_on_each(sessions.map_or(&[], |s| s), &all);
    }

    /// Say that on a connection, of each transfer with them.
    pub fn greet(&self, p: &PeerId, ctl: &Ctl) {
        let ours = self.transfers.going().filter(|t| t.rec.peer == *p);
        ours.flat_map(|t| t.greeting()).for_each(|m| ctl.send(m));
    }

    /// Remember how it ended, for who may ask.
    pub fn is_over(&mut self, p: &PeerId, id: TransferId, how: End, came: bool) {
        if came {
            self.came.insert(id, how);
        }
        if self.sessions(p).is_empty() {
            return;
        }
        let over = self.over.entry(*p).or_default();
        over.push_front((id, how));
        over.truncate(MAX_OVER);
    }

    pub(super) fn how_it_ended(&self, p: &PeerId, id: &TransferId) -> Option<End> {
        let mut over = self.over.get(p).into_iter().flatten();
        let over = over.find(|(of, _)| of == id).map(|(_, how)| how);
        over.or_else(|| self.came.get(id)).copied()
    }
}

impl Node {
    /// Do this with a transfer. If it changes what's said of it, that's saved, said and shown, and
    /// what follows from it is done.
    pub(super) fn deals<R>(
        &self,
        id: &TransferId,
        what: impl FnOnce(&mut Transfer) -> R,
    ) -> Option<R> {
        let mut st = self.inner.st.lock().unwrap();
        let t = st.transfers.get_mut(id)?;
        let (before, why) = (t.rec.deal, t.rec.why.clone());
        let out = what(t);
        let changed = t.rec.deal != before;
        let other = t.rec.why != why;
        if changed {
            self.changed(&mut st, id, &before);
        } else if other {
            let _ = t.save(&self.inner.store);
        }
        drop(st);
        if changed {
            self.went_on(id);
        } else if other {
            self.emit_update(id);
        }
        Some(out)
    }

    /// What's said of it is something else than `before`.
    pub(super) fn changed(&self, st: &mut State, id: &TransferId, before: &Deal) {
        let Some(t) = st.transfers.get_mut(id) else {
            return;
        };
        let deal = t.rec.deal;
        t.rec.updated_at = now_secs();
        if deal.mine != before.mine && !deal.mine.waits.any() && deal.end().is_none() {
            t.rec.why = None;
        }
        let ended = deal.end().is_some() && before.end().is_none();
        if ended && deal.mine.says != Says::Stops {
            // It isn't over because of what was wrong here.
            t.rec.why = None;
        }
        if ended && deal.end() == Some(End::Complete) && !t.sends() {
            t.rec.owed = self.inner.changers.getters();
        }
        // Before it's said: they never know more of us than we do.
        if t.save(&self.inner.store).is_err() {
            tracing::warn!("transfer {id} can't be saved");
        }
        if before.runs() && !deal.runs() {
            t.stops();
        }
        let says = deal.mine != before.mine;
        if ended {
            self.ends(st, id);
        }
        if says {
            st.say(id);
        }
    }

    pub(super) fn went_on(&self, id: &TransferId) {
        // What waits is saved, and its drive can be taken out.
        if self.with(id, |t| t.takes() && !t.rec.deal.runs()) == Some(true) {
            self.keep(*id, true);
        }
        self.emit_update(id);
        self.pump_of(id);
        self.inner.wake.notify_one();
    }

    /// It's over just now, however that came.
    fn ends(&self, st: &mut State, id: &TransferId) {
        let Some(t) = st.transfers.get_mut(id) else {
            return;
        };
        t.ends();
        t.give.stop();
        if t.rec.deal.end() == Some(End::Complete) && !t.sends() {
            self.hand_over(t);
        }
        self.clear(t);
        self.shares_over(st, id);
    }

    /// Take it off, as nobody needs it any more.
    pub(super) fn forget(&self, st: &mut State, id: &TransferId) {
        let Some(t) = st.transfers.get(id) else {
            return;
        };
        let (peer, end) = (t.rec.peer, t.rec.deal.end());
        let came = !t.sends() && t.rec.dest.is_some();
        if let Some(how) = end {
            st.is_over(&peer, *id, how, came);
        }
        let left = st.transfers.get_mut(id).map(|t| self.left(t));
        st.transfers.remove(id);
        st.keep_no_more(id);
        match left.filter(|left| !left.dirs.is_empty()) {
            // Noted until what's left of it is gone.
            Some(left) => self.delete(vec![Left {
                forget: true,
                ..left
            }]),
            None => {
                if let Err(e) = self.inner.store.delete_transfer(id) {
                    tracing::warn!("forgetting transfer {id}: {e}");
                }
            }
        }
    }

    // ----- what the other device says ----------------------------------------

    pub(super) fn on_say(&self, ctx: &SessCtx, id: TransferId, said: Said, heard: u64) {
        let mut st = self.inner.st.lock().unwrap();
        if self.is_shut_down() {
            return;
        }
        let Some(t) = st.transfers.get_mut(&id).filter(|t| t.rec.peer == ctx.peer) else {
            let how = st.how_it_ended(&ctx.peer, &id);
            return ctx.ctl.reply(Msg::Over { id, how });
        };
        let before = t.rec.deal;
        let answer = t.rec.deal.hear(said, heard);
        if t.rec.deal.theirs.n > before.theirs.n && t.takes() {
            t.tries_all();
        }
        t.stale |= t.rec.deal.heard != before.heard;
        let changed = t.rec.deal != before;
        match answer {
            Answer::Nothing => {}
            Answer::Mine => t.words().into_iter().for_each(|m| ctx.ctl.reply(m)),
            Answer::Over(how) => ctx.ctl.reply(Msg::Over { id, how: Some(how) }),
        }
        let theirs = t.rec.deal.theirs != before.theirs || t.rec.deal.end() != before.end();
        if theirs {
            self.changed(&mut st, &id, &before);
        }
        self.settles(&mut st, &id);
        drop(st);
        if theirs || changed && before.heard == 0 {
            self.went_on(&id);
        }
    }

    pub(super) fn on_over(&self, ctx: &SessCtx, id: TransferId, how: Option<End>) {
        let mut st = self.inner.st.lock().unwrap();
        if let Some((own, true)) = self.meant(&st, &ctx.peer, &id) {
            return self.gone(&mut st, &own, &ctx.peer, false);
        }
        let Some(t) = st.transfers.get_mut(&id).filter(|t| t.rec.peer == ctx.peer) else {
            return;
        };
        let before = t.rec.deal;
        t.rec.deal.over(how);
        let ended = t.rec.deal.end() != before.end();
        t.stale = true;
        if ended {
            self.changed(&mut st, &id, &before);
        } else if t.is_open() {
            // They've never heard of it: offer it once more.
            t.words().into_iter().for_each(|m| ctx.ctl.reply(m));
        }
        self.settles(&mut st, &id);
        drop(st);
        if ended {
            self.went_on(&id);
        }
    }

    /// They haven't answered an offer: it couldn't be read here when they came, or not be saved there.
    pub(super) fn offers_again(&self, id: &TransferId) {
        let mut st = self.inner.st.lock().unwrap();
        let Some(t) = st.transfers.get_mut(id).filter(|t| t.is_unheard()) else {
            return;
        };
        t.look_later();
        let peer = t.rec.peer;
        if st.knows(&peer) {
            st.say(id);
        }
    }

    /// One that was taken off the list is forgotten once they know how it ended, and nobody is at it
    /// any more: a file that's on its way may have to be deleted.
    pub(super) fn settles(&self, st: &mut State, id: &TransferId) {
        let gone = |t: &Transfer| t.rec.removed && t.rec.deal.settled() && !t.keeping;
        if st.transfers.get(id).is_some_and(gone) {
            self.forget(st, id);
        }
    }

    /// Whether one more offer from `peer`, of so many bytes, may wait for an answer. A stranger's takes
    /// the place of those that strangers withdrew.
    fn make_room(&self, st: &mut State, peer: &PeerId, bytes: usize) -> bool {
        let size = |t: &Transfer| {
            let first = t.rec.first.iter().map(|e| e.path.len() + 64);
            let with = t.rec.share.as_ref().map_or(0, Share::size);
            first.sum::<usize>() + with + KEPT_OF_OFFER
        };
        let theirs = st.transfers.values().filter(|t| t.rec.peer == *peer);
        let waiting = theirs.clone().filter(|t| t.is_offer());
        let familiar = st.familiar();
        // They can withdraw it and offer the next one as often as they like.
        let never = |t: &Transfer| !t.sends() && t.rec.done == (0, 0) && t.rec.dest.is_none();
        let over = |t: &Transfer| never(t) && t.rec.deal.settled();
        if familiar.contains(peer) {
            let mut all = bytes + KEPT_OF_OFFER + waiting.map(size).sum::<usize>();
            if all > MAX_WAITING_OFFERS {
                return false;
            }
            let past = theirs.filter(|t| over(t));
            let mut past: Vec<_> = past
                .map(|t| (t.rec.updated_at, size(t), t.rec.id))
                .collect();
            past.sort_unstable_by_key(|(at, ..)| std::cmp::Reverse(*at));
            let mut kept = 0;
            past.retain(|(_, size, _)| {
                (all, kept) = (all + size, kept + 1);
                all > MAX_WAITING_OFFERS || kept > MAX_WITHDRAWN
            });
            past.iter().for_each(|(.., id)| self.forget_offer(st, id));
            return true;
        }
        let waiting = waiting.count();
        drop(theirs);
        if waiting >= self.inner.cfg.max_pending_offers_per_peer {
            return false;
        }
        let offers = st.transfers.values();
        let mut offers: Vec<_> = offers
            .filter(|t| !familiar.contains(&t.rec.peer))
            .map(|t| (over(t), t.rec.updated_at, size(t), t.rec.id))
            .collect();
        // Those that are over last, and the oldest of them at the very end.
        offers.sort_unstable_by_key(|&(over, at, ..)| (over, std::cmp::Reverse(at)));
        let mut all = bytes + offers.iter().map(|o| o.2).sum::<usize>();
        while offers.len() >= MAX_STRANGERS || all > MAX_STRANGERS_OFFER {
            let Some((true, _, bytes, id)) = offers.pop() else {
                return false;
            };
            all -= bytes;
            self.forget_offer(st, &id);
        }
        true
    }

    fn forget_offer(&self, st: &mut State, id: &TransferId) {
        self.emit(Event::removed(*id));
        self.forget(st, id);
    }

    pub(super) fn on_offer(&self, ctx: &SessCtx, id: TransferId, offer: Offer) -> Result<()> {
        let mut st = self.inner.st.lock().unwrap();
        // They may just have been blocked.
        let blocked = st.peers.get(&ctx.peer).is_some_and(|p| p.blocked);
        if self.is_shut_down() || blocked {
            return Ok(());
        }
        let known = st.transfers.get(&id).map(|t| t.rec.peer == ctx.peer);
        let no = |how| ctx.ctl.reply(Msg::Over { id, how });
        match known {
            Some(true) => {
                drop(st);
                self.on_say(ctx, id, offer.said, 0);
                return Ok(());
            }
            // Someone else's has the same number: nobody does that by accident.
            Some(false) => return Ok(()),
            None => {}
        }
        if let Some(how) = st.how_it_ended(&ctx.peer, &id) {
            no(Some(how));
            return Ok(());
        }
        let Some(deal) = Deal::take(offer.said) else {
            return Err(Error::protocol("that's no offer"));
        };
        let size = offer.page.len() + offer.share.as_ref().map_or(0, Share::size);
        if deal.end().is_some() || !self.make_room(&mut st, &ctx.peer, size) {
            no(Some(End::Declined));
            return Ok(());
        }
        let mut list = List::new(self.inner.store.list(&id))?;
        if let Err(e) = list.add(&offer.page) {
            tracing::warn!("an offer that can't be taken: {e}");
            let _ = self.inner.store.delete_transfer(&id);
            // If it's our disk, it can still come the next time they offer it.
            if !matches!(e, Error::Io(_)) {
                no(Some(End::Declined));
            }
            return Ok(());
        }
        let mut rec = Record::new(id, ctx.peer, deal);
        rec.note = offer.note;
        let Wanted { files, bytes, .. } = offer.said.wanted;
        (rec.files, rec.bytes) = (files.max(list.files()), bytes.max(list.bytes()));
        rec.first = first_of(&list)?;
        rec.common = offer.share.as_ref().map(|s| s.id);
        rec.share = offer.share;
        rec.pages = offer.pages.max(1);
        let mut t = Transfer::new(rec, &self.inner.drives);
        t.pages = t.rec.pages;
        t.list = Some(list);
        t.meets(self.peer_id());
        if st.familiar().contains(&ctx.peer) {
            t.next_pages(ctx.sid, &ctx.ctl);
        }
        let _ = t.save(&self.inner.store);
        t.words().into_iter().for_each(|m| ctx.ctl.reply(m));
        st.transfers.insert(id, t);
        self.take_or_ask(st, &ctx.peer, id);
        self.is_listed(id);
        Ok(())
    }

    /// Take what `peer` offers, or ask the user.
    fn take_or_ask(&self, st: Guard<'_, State>, peer: &PeerId, id: TransferId) {
        let policy = &self.inner.policy;
        let how = AcceptOptions::default();
        let Some(trust) = policy.trust().cloned() else {
            let p = st.peers.get(peer);
            if p.is_some_and(|p| p.accepts()) {
                drop(st);
                // It fails only if the user was faster.
                let _ = self.accept_inner(id, how, false);
            } else {
                self.emit_offer(&st, &id);
            }
            return;
        };
        let (me, peer) = (self.clone(), *peer);
        tokio::spawn(async move {
            if trust.takes(&peer).await && me.accept_inner(id, how, false).is_ok() {
                return;
            }
            let st = me.inner.st.lock().unwrap();
            if st.transfers.get(&id).is_some_and(Transfer::is_offer) {
                me.emit_offer(&st, &id);
            }
        });
    }

    // ----- what the user does --------------------------------------------------

    /// Accept an offer (optionally a subset, optionally into a chosen dir).
    pub fn accept(&self, id: TransferId, opts: AcceptOptions) -> Result<()> {
        self.accept_inner(id, opts, true)
    }

    /// `asked`: by the user, who deals with whoever sends it.
    fn accept_inner(&self, id: TransferId, opts: AcceptOptions, asked: bool) -> Result<()> {
        let dest = opts.dest_dir.or_else(|| {
            let st = self.inner.st.lock().unwrap();
            let t = st.transfers.get(&id);
            t.map(|t| self.dest_of(&st, &t.rec))
        });
        let dest = dest.ok_or_else(no_transfer)?;
        let (there, drives) = waiting(|| {
            // Or it was. A link leads to where that is.
            let drives = &self.inner.drives;
            let there = dest.exists() || dest.is_symlink() || drives.away(&dest).is_some();
            self.note_drive(&dest);
            (there, drives.only(&drives.of(&dest)))
        });
        let holding = self.inner.policy.holding();
        let taken = self.deals(&id, |t| {
            t.accepts(opts.files.as_ref(), dest, there, &drives)?;
            // Held from the start on a metered network, before anything is asked for.
            let held = holding && !t.rec.allow_metered;
            t.rec.deal.wait(Waits::METERED, held);
            Ok::<_, Error>((t.rec.peer, t.rec.share.is_none()))
        });
        let (peer, alone) = taken.ok_or_else(no_transfer)??;
        if alone && asked {
            self.inner.st.lock().unwrap().deals_with(peer);
        }
        // One of only empty files may already be complete.
        self.settle(&id);
        Ok(())
    }

    pub fn reject(&self, id: TransferId) -> Result<()> {
        let said = self.deals(&id, |t| t.is_offer() && t.rec.deal.say(Says::No));
        match said.ok_or_else(no_transfer)? {
            true => Ok(()),
            false => Err(Error::Other("This offer was already answered.".into())),
        }
    }

    pub fn pause(&self, id: TransferId) -> Result<()> {
        self.goes(id, |t| _ = t.rec.deal.wait(Waits::PAUSED, true))
    }

    /// Go on, and try once more whatever it waits for.
    pub fn resume(&self, id: TransferId) -> Result<()> {
        self.goes(id, |t| {
            t.rec.deal.wait(Waits::PAUSED, false);
            t.look_now();
            if t.takes() {
                // If its folder was deleted, it's made again.
                t.anyway |= t.rec.deal.mine.waits.has(Waits::PLACE);
                t.tries_all();
            }
        })?;
        self.inner.wake.notify_one();
        Ok(())
    }

    /// Something that only makes sense until it's over.
    pub(super) fn goes(&self, id: TransferId, what: impl FnOnce(&mut Transfer)) -> Result<()> {
        let done = self.deals(&id, |t| {
            let open = t.is_open() && !t.is_offer();
            open.then(|| what(t))
        });
        done.ok_or_else(no_transfer)?
            .ok_or_else(|| Error::Other("This transfer isn't running (any more).".into()))
    }

    /// End it. Whether what's already done of it is deleted here too.
    pub fn cancel(&self, id: TransferId, delete: bool) -> Result<()> {
        let there = self.deals(&id, |t| t.cancels(delete));
        self.delete_placed(&id, there.ok_or_else(no_transfer)??);
        Ok(())
    }

    /// Delete files that were received, unless they were changed since.
    pub(super) fn delete_placed(&self, id: &TransferId, there: Vec<(Listed, PathBuf)>) {
        let dest = self.with(id, |t| t.rec.dest.clone()).flatten();
        if let Some(dest) = dest.filter(|_| !there.is_empty()) {
            self.apart(("delete", dest, there), |_, (_, dest, there)| {
                for (of, at) in &there {
                    let is = std::fs::symlink_metadata(at);
                    if is.is_ok_and(|is| walk::is_same(&is, &of.entry)) {
                        let _ = std::fs::remove_file(at);
                    }
                }
                // Folders that nothing is in any more.
                let within = |dir: &&Path| *dir != dest && dir.starts_with(&dest);
                let dirs = there.iter().flat_map(|(_, at)| at.ancestors().skip(1));
                let mut dirs = Vec::from_iter(HashSet::<_>::from_iter(dirs.filter(within)));
                dirs.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));
                dirs.iter().for_each(|dir| _ = std::fs::remove_dir(dir));
            });
        }
    }

    /// Take one that's over off the list.
    pub fn remove(&self, id: TransferId) -> Result<()> {
        let mut st = self.inner.st.lock().unwrap();
        let t = st.transfers.get_mut(&id).filter(|t| !t.rec.removed);
        let t = t.ok_or_else(no_transfer)?;
        if t.is_open() {
            return Err(Error::Other(
                "This transfer is still going: cancel it first, then remove it.".into(),
            ));
        }
        t.rec.removed = true;
        let _ = t.save(&self.inner.store);
        st.keep_no_more(&id);
        self.settles(&mut st, &id);
        self.emit(Event::removed(id));
        Ok(())
    }

    /// Go on without the files that can't be had. Sender: or list what's there without them.
    pub fn finish_without(&self, id: TransferId) -> Result<()> {
        self.goes(id, |t| {
            t.look_now();
            if t.sends() {
                t.without_held();
                t.rec.deal.again();
            } else if let Some(list) = &t.list {
                let _ = t.get.leave_held(list);
                t.wants();
                t.rec.deal.wait(Waits::FILES, false);
            }
        })?;
        self.settle(&id);
        Ok(())
    }

    // ----- limits and choices -----------------------------------------------

    pub fn set_transfer_rate_limit(&self, id: TransferId, limit: Option<u64>) -> Result<()> {
        self.with(&id, |t| {
            t.rec.rate_limit = limit;
            t.save(&self.inner.store)
        })
        .ok_or_else(no_transfer)??;
        self.emit_update(&id);
        self.pump_of(&id);
        Ok(())
    }

    pub fn set_allow_metered(&self, id: TransferId, on: bool) -> Result<()> {
        self.with(&id, |t| {
            t.rec.allow_metered = on;
            t.save(&self.inner.store)
        })
        .ok_or_else(no_transfer)??;
        self.update_holds();
        self.emit_update(&id);
        Ok(())
    }

    /// Hold what isn't to use a metered network, and let go of the others.
    pub(super) fn update_holds(&self) {
        let holding = self.inner.policy.holding();
        let ids: Vec<_> = {
            let st = self.inner.st.lock().unwrap();
            let open = st
                .transfers
                .going()
                .filter(|t| t.is_open() && !t.is_offer());
            let other = open.filter(|t| {
                let hold = holding && !t.rec.allow_metered;
                t.rec.deal.mine.waits.has(Waits::METERED) != hold
            });
            other.map(|t| t.rec.id).collect()
        };
        for id in ids {
            self.deals(&id, |t| {
                let hold = holding && !t.rec.allow_metered;
                t.rec.deal.wait(Waits::METERED, hold)
            });
        }
    }

    /// Which of these files to get first, last or not at all.
    pub fn set_file_priority(
        &self,
        id: TransferId,
        files: &Ranges,
        priority: FilePriority,
    ) -> Result<()> {
        let done = self.deals(&id, |t| {
            if !t.takes() {
                return Err(Error::Other(
                    "Only what's being received has an order.".into(),
                ));
            }
            let mut choice = t.get.got.choice.clone();
            for r in files.iter() {
                let r = r.start..r.end.min(t.rec.files);
                let all = [&mut choice.skip, &mut choice.high, &mut choice.low];
                all.into_iter().for_each(|set| set.remove(r.clone()));
                match priority {
                    FilePriority::Skip => choice.skip.insert(r),
                    FilePriority::High => choice.high.insert(r),
                    FilePriority::Low => choice.low.insert(r),
                    FilePriority::Normal => {}
                }
            }
            if choice.skip.count() == t.rec.files {
                return Err(Error::Other(
                    "That would be all of them: cancel it instead.".into(),
                ));
            }
            t.choose(choice)
        });
        done.ok_or_else(no_transfer)??;
        self.settle(&id);
        self.emit_update(&id);
        self.pump_of(&id);
        Ok(())
    }
}

/// What someone offers.
pub(super) struct Offer {
    pub said: Said,
    pub note: Option<String>,
    pub share: Option<Share>,
    pub pages: u64,
    pub page: Vec<u8>,
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::{
        crash::kept,
        rules::proofs::two,
        whole::{anything, now},
        Step,
    };
    use std::{mem::ManuallyDrop, ptr::write};

    /// Any one that isn't received here, or of which only what's said matters.
    fn any(deal: Deal) -> ManuallyDrop<Transfer> {
        let mut t = ManuallyDrop::new(anything::<Transfer>());
        // Whatever was in it is nothing.
        unsafe {
            write(&mut t.rec.deal, deal);
            write(&mut t.rec.listed, kani::any());
            write(&mut t.rec.updated_at, kani::any_where(|at| *at < 1 << 40));
            write(&mut t.give, Give::default());
            write(&mut t.looking, kani::any());
            write(&mut t.looked, kani::any_where(|n| *n < 1 << 30));
            write(&mut t.look_at, kani::any::<bool>().then(now));
        }
        t
    }

    /// Always the same.
    fn just_now() -> Instant {
        unsafe { std::mem::transmute([1u64, 0]) }
    }

    fn at_some_time() -> u64 {
        kani::any_where(|at| *at < 1 << 40)
    }

    kept! {
        /// A sender that nothing goes on with. Then the loop does something about it once it's time, or
        /// its user paused it, or it's up to the receiver, who has heard of it.
        #[kani::unwind(4)]
        #[kani::stub(Instant::now, now)]
        fn a_sender_is_woken_or_was_heard() {
            let mut t = any(kani::any());
            kani::assume(t.sends() && t.is_open() && !t.looking);
            let waits = t.rec.deal.mine.waits;
            if t.rec.listed {
                // Only what lists its files says that some are missing, until it can.
                kani::assume(!waits.has(Waits::FILES));
                if kani::any() {
                    t.give.held.insert(0, (1, crate::wire::Why::Away, None));
                }
            }
            let at = t.look_at.unwrap_or_else(now);
            match t.next_step(at) {
                Some(step) => {
                    kani::cover!(matches!(step, Step::Lists), "it's to be listed");
                    kani::cover!(matches!(step, Step::Agrees), "a module may work by now");
                    kani::cover!(matches!(step, Step::LooksForHeld), "some may be back");
                    kani::cover!(matches!(step, Step::Offers), "nobody has answered");
                }
                None => {
                    let heard = t.rec.listed && t.rec.deal.theirs.n > 0;
                    let up_to_them = !waits.has(Waits::MODULE) && t.give.held.is_empty();
                    assert!(waits.has(Waits::PAUSED) || heard && up_to_them);
                    kani::cover!(!waits.any(), "it's up to them");
                }
            }
        }
    }

    kept! {
        /// However often it was of no use to look at what's wrong: the next time is about a minute
        /// away at most, and never at once.
        #[kani::unwind(4)]
        #[kani::stub(Instant::now, just_now)]
        fn it_is_looked_at_again_soon() {
            let mut t = any(kani::any());
            t.look_later();
            let wait = t.look_at.unwrap() - just_now();
            assert!(Duration::from_secs(2) <= wait && wait <= Duration::from_secs(64));
            kani::cover!(wait == Duration::from_secs(64), "it was of no use many times");
        }
    }

    kept! {
        /// Two that aren't connected, and that it isn't over for: one of them looks for the other, or
        /// each waits for something of its own and the other has heard of that. The sender may still
        /// be about to find out what's in it.
        #[kani::unwind(4)]
        #[kani::stub(crate::store::now_secs, at_some_time)]
        fn one_of_them_looks_for_the_other() {
            let (s, r) = two();
            kani::assume(s.end().is_none() && r.end().is_none());
            let (from, to) = (any(s), any(r));
            let looks = from.wants_connection() || to.wants_connection();
            let waits = |t: &Transfer| t.rec.deal.mine.waits.any() || t.is_offer();
            assert!(looks || waits(&from) && waits(&to));
            assert!(looks || !from.rec.listed || r.theirs == s.mine);
            assert!(looks || s.theirs == r.mine);
            kani::cover!(!looks && from.rec.listed, "both wait");
            kani::cover!(looks && s.mine.waits.any() && r.mine.waits.any(), "one hasn't heard it");
        }
    }
}
