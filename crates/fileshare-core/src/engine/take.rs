//! Receiving: asks for what's missing, writes what comes, makes it safe, and puts each file where it
//! belongs. What there is to know for that is in [`get`](super::get).

#[cfg(kani)]
use super::small::{HashMap, HashSet};
use super::{
    deal::{Folder, Question, Transfer},
    fsio::{self, Spot},
    get::{Choice, Piece, Secured, Where, SAVE_AFTER},
    line::{Came, Expected, Full, Goes, Wrote},
    list::{List, Listed},
    paths::{self, Lane, PATIENCE},
    ranges::Ranges,
    rules::{Says, Waits},
    staged::{self, Found, Kept, Unsafe},
    *,
};
use crate::{
    store::path::One,
    wire::{At, Not, Region, Why, MAX_RANGES},
};
use std::io::{self, ErrorKind};

/// What files are made of is known for so many bytes ahead of what's asked for. Of tiny ones, so
/// many pieces, or questions.
const AHEAD: u64 = 128 << 20;
/// If there's a limit, no more is on its way from one than may come in so many seconds.
const SECONDS: u64 = 2;
const PIECES: usize = 1 << 16;
const PIECES_OF_ALL: usize = 1 << 18;
const REGIONS: usize = 8;
/// So many pages of the list of files are asked for at once.
const PAGES: u64 = 8;
/// How often a file may be something else than what was said of it.
const MAX_WRONG: u32 = 3;
/// How often to say how far it is.
pub(super) const TELL_EVERY: Duration = Duration::from_millis(100);

/// A piece that was asked for: when, on which session, and of whom.
pub(super) struct InFlight {
    pub at: Instant,
    /// When it should be here.
    pub due: Instant,
    /// How long it had been asked for by then, over other paths.
    pub waited: Duration,
    pub who: PeerId,
    pub sess: u64,
    pub len: u64,
}

/// What to say to ask for more.
#[derive(Default)]
pub(super) struct Asks {
    /// Over which path.
    pub(super) said: Vec<(usize, Msg)>,
    /// How many bytes that is.
    bytes: u64,
    /// Paths that don't bring what they were asked for.
    late: Vec<usize>,
}

/// What came of some that were written.
#[derive(Default)]
pub(super) struct Outcome {
    progress: Option<(u64, u64)>,
    keep: bool,
    pub(super) said: Option<String>,
}

// ----- the list of files, and what's wanted of it --------------------------------

impl Transfer {
    /// Ask for more of the list.
    pub fn next_pages(&mut self, sess: u64, ctl: &Ctl) {
        let Some(list) = self
            .list
            .as_ref()
            .filter(|_| !self.sends() && self.is_open())
        else {
            return;
        };
        let here = list.pages();
        match self.page_from {
            Some((on, _)) if on != sess => return,
            Some(_) => {}
            None => self.pages_asked = here,
        }
        let (from, to) = (self.pages_asked.max(here), self.pages.min(here + PAGES));
        for page in from..to {
            let id = self.rec.id;
            ctl.send(Msg::GetList { id, page });
        }
        if from < to {
            (self.pages_asked, self.page_from) = (to, Some((sess, Instant::now())));
        } else if here >= self.pages {
            self.page_from = None;
        }
    }

    /// Which of these sessions to ask for those: another one if they don't come.
    pub fn asks_pages_on<'a>(&mut self, all: &'a [Sess]) -> Option<&'a Sess> {
        let late = self.page_from.filter(|(_, at)| at.elapsed() > PATIENCE);
        let on = all.iter().filter(|s| s.feats.said_hello());
        let other = late.and_then(|(late, _)| on.clone().find(|s| s.id != late));
        if other.is_some() {
            self.page_from = None;
        }
        let on = on
            .clone()
            .find(|s| self.page_from.is_none_or(|(on, _)| on == s.id));
        other.or(on)
    }

    /// A page of the list came on this session: whether that's all of them now. None if it's of no use.
    fn hears_page(&mut self, (sess, ctl): (u64, &Ctl), page: u64, data: &[u8]) -> Option<bool> {
        // Once it has all of them, nothing is added.
        let its = self.page_from.is_some() && !self.is_listed();
        let list = self.list.as_mut().filter(|_| its)?;
        if page > list.pages() {
            // One before it is missing: it has to come again after that.
            self.pages_asked = self.pages_asked.min(page);
        }
        if page != list.pages() {
            return None;
        }
        // The user said yes to what they were offered, and to nothing else.
        let more = |l: &List| l.files() > self.rec.files || l.bytes() > self.rec.bytes;
        let added = list.add(data).and_then(|()| match more(list) {
            true => Err(Error::protocol("it's more than they offered")),
            false => Ok(()),
        });
        match added {
            Ok(()) => self.page_from = self.page_from.map(|(on, _)| (on, Instant::now())),
            Err(Error::Io(e)) => {
                self.page_from = None;
                self.lost_track(e.into());
                return None;
            }
            // They can't say it another way the next time.
            Err(e) => {
                self.rec.deal.say(Says::Stops);
                self.rec.why = Some(format!("Their list of files can't be used: {e}."));
                return None;
            }
        }
        self.next_pages(sess, ctl);
        Some(self.is_listed())
    }

    /// All files it has are known here.
    pub fn is_listed(&self) -> bool {
        self.list.as_ref().is_some_and(|l| l.pages() >= self.pages)
    }

    /// All of its list came, and was to be made safe.
    pub(super) fn has_list(&mut self, saved: io::Result<()>) {
        self.looking = false;
        if let Err(e) = saved {
            return self.lost_track(e.into());
        }
        // Of one that was offered anew meanwhile, more may be to come.
        let list = self.list.as_ref().filter(|_| self.is_listed());
        let Some(list) = list else { return };
        (self.rec.files, self.rec.bytes) = (list.files(), list.bytes());
        (self.rec.listed, self.stale) = (true, true);
        if self.takes() {
            let choice = self.get.got.choice.clone();
            if let Err(e) = self.choose(choice) {
                self.lost_track(e);
            }
        }
    }

    /// The user wants these.
    pub fn choose(&mut self, choice: Choice) -> Result<()> {
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        self.get.choose(choice, list)?;
        self.wants();
        Ok(())
    }

    /// Say how much that is.
    pub fn wants(&mut self) {
        let wanted = self.get.wanted((self.rec.files, self.rec.bytes));
        self.rec.deal.want(wanted);
    }

    /// Where the files are that have their place.
    pub fn placed_at(&self) -> Vec<(Listed, PathBuf)> {
        let Some(list) = self.list.as_ref().filter(|_| !self.sends()) else {
            return Vec::new();
        };
        let files = self.get.got.placed.iter();
        let all = files.flat_map(|r| list.some(r, usize::MAX).unwrap_or_default());
        all.filter_map(|of| self.place_of(&of).map(|at| (of, at)))
            .collect()
    }

    pub fn place_of(&self, of: &Listed) -> Option<PathBuf> {
        place_of(self.rec.dest.as_ref()?, &self.get.got, of)
    }

    /// Whether one of its files was put there.
    pub fn put(&self, list: &List, path: &Path) -> bool {
        let (got, dest) = (&self.get.got, self.rec.dest.as_ref());
        let file = got.names.iter().find(|(_, at)| at.0 == path);
        let file = file.map(|(file, _)| *file).or_else(|| {
            let mut parts = path.strip_prefix(dest?).ok()?.iter();
            let top = parts.next()?.to_str()?;
            let was = got.tops.iter().find(|(_, now)| *now == top);
            let mut rel = was.map_or(top, |(was, _)| was).to_string();
            for part in parts {
                rel.push('/');
                rel.push_str(part.to_str()?);
            }
            Some(list.find(&rel).ok()??.index)
        });
        let at = file.filter(|file| got.placed.has(*file));
        let at = at.and_then(|file| self.place_of(&list.get(file).ok()?));
        at.is_some_and(|at| at == path)
    }

    /// Why it can't go on: something is wrong with what's saved of it.
    pub(super) fn lost_track(&mut self, e: Error) {
        tracing::warn!("transfer {}: {e}", self.rec.id);
        self.rec.why = Some(format!("What's saved of it can't be read or written: {e}."));
        self.rec.deal.wait(Waits::PLACE, true);
        self.folder = Folder::New;
        self.look_later();
    }
}

/// Where a file that's received in this folder is, or would be.
pub(super) fn place_of(folder: &Path, got: &get::Got, of: &Listed) -> Option<PathBuf> {
    if let Some(at) = got.names.get(&of.index) {
        return Some(at.0.clone());
    }
    let path = match of.entry.path.split_once('/') {
        Some((top, rest)) => {
            let top = got.tops.get(top).map_or(top, |top| top);
            [top, rest].join("/")
        }
        None => of.entry.path.clone(),
    };
    manifest::safe_join(folder, &path).ok()
}

impl Node {
    /// The next page of the list came.
    pub(super) fn on_list(&self, ctx: &SessCtx, id: TransferId, page: u64, data: Vec<u8>) {
        let all = self.deals(&id, |t| {
            let its = t.rec.peer == ctx.peer;
            its.then(|| t.hears_page((ctx.sid, &ctx.ctl), page, &data))?
        });
        match all.flatten() {
            Some(true) => self.is_listed(id),
            Some(false) => self.pump_peer(&ctx.peer),
            None => {}
        }
    }

    /// The whole list is there: it stays there.
    pub(super) fn is_listed(&self, id: TransferId) {
        let at = self.with(&id, |t| {
            let new = !t.sends() && t.is_open() && !t.rec.listed && !t.looking && t.is_listed();
            t.looking |= new;
            new.then(|| Some((t.list.as_ref()?.path().to_path_buf(), t.begins.clone())))
        });
        let Some(at) = at.flatten() else { return };
        self.apart(("list", id, at), |node, (_, id, at)| {
            let Some((at, its)) = at else { return };
            let saved = list::sync(&at);
            node.deals(&id, |t| {
                // It may be another one by now, if it was withdrawn and is offered again.
                if Arc::ptr_eq(&t.begins, &its) {
                    t.has_list(saved);
                }
            });
            node.settle(&id);
            node.pump_of(&id);
        });
    }
}

// ----- asking --------------------------------------------------------------------

impl Transfer {
    /// How many bytes of it may be on their way.
    fn ahead(&self, cfg: &NodeConfig) -> u64 {
        cfg.max_inflight as u64 * u64::from(manifest::DEFAULT_CHUNK_SIZE)
    }

    /// Ask what files that come next are made of.
    pub(super) fn learns(&mut self, lanes: &mut [Lane], out: &mut Asks) -> Result<()> {
        // One may keep it all to itself, and not even seem dead.
        for (of, asked) in &mut self.regions {
            let waited = asked.at.elapsed();
            let was = lanes.iter().position(|l| l.sess == asked.sess);
            let was = was.filter(|_| waited > PATIENCE + asked.waited);
            let to = lanes
                .iter()
                .position(|l| l.sess != asked.sess && !l.benched);
            if let Some((was, to)) = was.zip(to) {
                lanes[was].benched = true;
                out.late.push(was);
                *asked = Question {
                    sess: lanes[to].sess,
                    at: Instant::now(),
                    waited: waited + asked.waited,
                };
                let (id, of) = (self.rec.id, of.clone());
                out.said.push((to, Msg::GetCuts { id, of }));
            }
        }
        let coming = self.regions.keys().map(|r| r.bytes.end - r.bytes.start);
        let mut coming = coming.sum::<u64>();
        // Of what the others have too as much as possible: they can go on while the sender is away.
        let (ahead, pieces) = match self.swarm {
            None => (AHEAD, PIECES),
            Some(_) => (u64::MAX, PIECES_OF_ALL),
        };
        while self.regions.len() < REGIONS
            && self.get.pieces.waiting() + coming + self.inflight.bytes() + self.line.here() < ahead
            && self.get.pieces.len() + self.get.ready.len() < pieces
        {
            let Some(of) = self.asks_about_next(lanes, out)? else {
                break;
            };
            coming += of.bytes.end - of.bytes.start;
        }
        Ok(())
    }

    /// About which files. None if there are none left to ask about.
    pub(super) fn asks_about_next(
        &mut self,
        lanes: &[Lane],
        out: &mut Asks,
    ) -> Result<Option<Region>> {
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        let asked = |l: &Lane| self.regions.values().filter(|q| q.sess == l.sess).count();
        let on = lanes.iter().enumerate();
        let on = on.min_by_key(|(_, l)| (l.benched, asked(l)));
        let Some((on, lane)) = on else {
            return Ok(None);
        };
        let Some(of) = self.get.next_region(list)? else {
            return Ok(None);
        };
        let asked = Question {
            sess: lane.sess,
            at: Instant::now(),
            waited: Duration::ZERO,
        };
        if !of.bytes.is_empty() {
            self.regions.insert(of.clone(), asked);
            let (id, of) = (self.rec.id, of.clone());
            out.said.push((on, Msg::GetCuts { id, of }));
        }
        Ok(Some(of))
    }

    /// What to ask for next, and over which of the paths: as much as the limits allow and there's
    /// room for.
    pub(super) fn asks(
        &mut self,
        cfg: &NodeConfig,
        whose: PeerId,
        lanes: &mut [Lane],
        budget: Option<u64>,
        room: u64,
    ) -> Result<Asks> {
        let mut out = Asks::default();
        if !self.takes() || !self.is_moving() || self.folder != Folder::There || lanes.is_empty() {
            return Ok(out);
        }
        if whose == self.rec.peer {
            self.learns(lanes, &mut out)?;
        }
        let now = Instant::now();
        // If many have to share what there's room for, that's all of its share.
        let most = self.ahead(cfg).min(self.load() + room);
        let (mut has, mut count) = (self.load(), self.inflight.len() + self.line.count());
        if self.swarm.is_some() {
            // What one of them could have more of has nothing to do with what's on its way from others.
            let all = self.inflight.values();
            let its = all.filter(|c| lanes.iter().any(|l| l.sess == c.sess));
            (has, count) = (self.line.here(), self.line.count());
            its.for_each(|c| (has, count) = (has + c.len, count + 1));
            lanes.iter_mut().for_each(|l| l.careful = true);
            if !self.inflight.is_empty() && paths::pick(lanes, 0, u64::MAX, false).is_none() {
                return Ok(out);
            }
        }
        let ahead = most.saturating_sub(has).min(room);
        let more = MAX_INFLIGHT.max(cfg.max_inflight).saturating_sub(count);
        let mut asks: Vec<Vec<At>> = vec![Vec::new(); lanes.len()];
        // Not for every one that arrives: the next few make room too.
        if count > 0 && (ahead < most / 8 || more < MAX_INFLIGHT / 8) {
            // Unless there's a path with nothing to do, and all of it was asked of others: they may
            // have become slow.
            if lanes.iter().any(|l| l.chunks == 0) && budget != Some(0) {
                self.rescue(now, (whose, lanes), &mut asks);
            }
            self.said(&whose, &asks, &mut out);
            return Ok(out);
        }
        let most = budget.map_or(ahead, |b| b.min(ahead));
        // So that no path is last with what another would have had sooner.
        let wanted = self.get.wanted((self.rec.files, self.rec.bytes)).bytes;
        let left = match lanes.len() {
            1 => u64::MAX,
            _ => wanted.saturating_sub(self.get.bytes()),
        };
        let (wanted, none) = self.next_pieces(&whose, (more, most), now);
        for (at, len) in wanted {
            let first = self.inflight.is_empty();
            let Some(on) = paths::pick(lanes, len.into(), left, first) else {
                let from = self.get.pieces.key(at);
                if let Some((s, from)) = self.swarm.as_mut().zip(from) {
                    s.not_from(&whose, from);
                }
                break;
            };
            self.asks_for(now, (whose, &mut lanes[on]), (at, len));
            asks[on].push((at, len));
            out.bytes += u64::from(len);
        }
        // Nothing is left to ask for.
        if none {
            self.rescue(now, (whose, lanes), &mut asks);
            for (at, len) in self.late(lanes, &whose, now) {
                let Some(on) = paths::pick(lanes, len.into(), u64::MAX, false) else {
                    break;
                };
                self.too_slow(at, now);
                self.ask(now, (whose, &mut lanes[on]), at, len.into());
                asks[on].push((at, len));
                out.bytes += u64::from(len);
            }
        }
        self.said(&whose, &asks, &mut out);
        Ok(out)
    }

    /// What to ask someone for, up to so many pieces and bytes. And whether there's nothing.
    fn next_pieces(
        &mut self,
        whose: &PeerId,
        most: (usize, u64),
        now: Instant,
    ) -> (get::Few<At>, bool) {
        if let Some(s) = &mut self.swarm {
            let more = !self.regions.is_empty();
            return s.wants(whose, &mut self.get, most, more, now);
        }
        let mut sum = 0;
        let all = self.get.pieces.todo((0, 0)).map(|(_, at)| at);
        let some = all.take(most.0).take_while(|(_, len)| {
            let is = sum < most.1;
            sum += u64::from(*len);
            is
        });
        (some.collect(), self.get.pieces.waiting() == 0)
    }

    fn said(&self, whose: &PeerId, asks: &[Vec<At>], out: &mut Asks) {
        let common = self.swarm.as_ref().map(|s| s.id);
        let common = common.filter(|_| *whose != self.rec.peer);
        for (on, all) in asks.iter().enumerate() {
            let some = all.chunks(MAX_RANGES).map(|some| Msg::Get {
                id: common.unwrap_or(self.rec.id),
                what: some.to_vec(),
            });
            out.said.extend(some.map(|m| (on, m)));
        }
    }

    /// Paths with nothing to do take over what a slower one would be last with.
    fn rescue(
        &mut self,
        now: Instant,
        (whose, lanes): (PeerId, &mut [Lane]),
        asks: &mut [Vec<At>],
    ) {
        if lanes.len() < 2 {
            return;
        }
        // It was moved to where it is: that path gets as long as it had before, or it would go back
        // and forth while its sender takes their time.
        let long = |c: &InFlight| now.duration_since(c.at) >= c.waited;
        let asked = |c: &InFlight| {
            // Those that are about to come may be a bit late.
            let late = now > c.due + (c.due - c.at) / 4;
            (now.duration_since(c.at), late)
        };
        let late = self.inflight.iter().filter(|(_, c)| long(c));
        let mut late: Vec<_> = late.map(|(&at, c)| (at, c.sess, c.len, asked(c))).collect();
        // What was asked for last comes last. The first may be on its way.
        late.sort_unstable_by_key(|&(at, .., (ago, _))| (ago, std::cmp::Reverse(at)));
        for (at, sess, len, asked) in late {
            let Some(on) = lanes.iter().position(|l| l.sess == sess) else {
                continue;
            };
            if let Some(to) = paths::rescuer(lanes, on, len, asked) {
                lanes[on].remove(len);
                self.ask(now, (whose, &mut lanes[to]), at, len);
                asks[to].push((at, len as u32));
            }
        }
    }

    /// A piece that waits is asked of a path.
    pub(super) fn asks_for(&mut self, now: Instant, of: (PeerId, &mut Lane), (at, len): At) {
        self.get.pieces.put(at, Where::Asked);
        self.ask(now, of, at, len.into());
    }

    /// Note that a piece is asked of a path.
    fn ask(&mut self, now: Instant, (who, lane): (PeerId, &mut Lane), at: u64, len: u64) {
        lane.add(len);
        let expected = Duration::from_secs_f64(lane.finish(0).unwrap_or(0.0).min(600.0));
        let before = self.inflight.get(&at);
        let waited = before.map_or(Duration::ZERO, |c| now.duration_since(c.at) + c.waited);
        self.inflight.insert(
            at,
            InFlight {
                at: now,
                due: now + expected,
                waited,
                who,
                sess: lane.sess,
                len,
            },
        );
    }

    /// It didn't come from who was asked last.
    pub fn comes_not(&mut self, sess: u64, at: u64) {
        if self.inflight.get(&at).is_some_and(|c| c.sess == sess) {
            self.inflight.remove(&at);
            if self.get.pieces.place(at) == Some(Where::Asked) {
                self.get.pieces.put(at, Where::Todo);
            }
        }
    }

    /// The sender can't send these.
    pub(super) fn not_these(&mut self, not: &[Not]) -> Result<Ranges> {
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        let mut gone = Ranges::default();
        for Not { files, why, .. } in not {
            let files = files.start.min(list.files())..files.end.min(list.files());
            gone.insert(files.clone());
            match why {
                Why::Left => self.get.leave(files, list)?,
                why => self.get.hold(files, *why, None, list)?,
            }
        }
        if not.iter().any(|n| n.why == Why::Left) {
            self.wants();
        }
        if !not.iter().all(|n| self.rec.deal.counts(n.said)) {
            self.get.unhold();
        }
        Ok(gone)
    }

    /// These don't come over this session, and those files not for now.
    pub(super) fn hears_without(&mut self, sess: u64, what: &[At], not: &[Not]) {
        if !self.takes() {
            return;
        }
        what.iter().for_each(|(at, _)| self.comes_not(sess, *at));
        if let Err(e) = self.not_these(not) {
            self.lost_track(e);
        }
    }

    /// The answer to what was asked about some files. Those of the pieces that are new and that it's
    /// worth to `look` for here.
    pub(super) fn hears_cuts(
        &mut self,
        of: &Region,
        cuts: Vec<(u32, Hash)>,
        not: &[Not],
        looks: impl Fn(&Piece) -> bool,
    ) -> Vec<Piece> {
        if !self.regions.contains_key(of) {
            return Vec::new();
        }
        let new = match cuts.is_empty() && not.is_empty() {
            true => self.asks_later(of).map(|()| get::Few::default()),
            false => self
                .not_these(not)
                .and_then(|gone| self.knows(of, cuts, &gone)),
        };
        let new = new.unwrap_or_else(|e| {
            self.lost_track(e);
            get::Few::default()
        });
        let (new, not): (_, Vec<_>) = new.into_iter().partition(looks);
        self.not_here(&not);
        new
    }

    /// These have to be sent, unless they're here by now.
    pub(super) fn not_here(&mut self, pieces: &[Piece]) {
        for p in pieces {
            if self.get.pieces.place(p.at) == Some(Where::Seeking) {
                self.get.pieces.put(p.at, Where::Todo);
            }
        }
    }

    /// They can't say now: they wait, or do by the time that they're asked.
    pub(super) fn asks_later(&mut self, of: &Region) -> Result<()> {
        self.regions.remove(of);
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        self.get.unseek(of, list);
        Ok(())
    }

    /// The pieces that some files are made of came, but for those that are `gone`.
    pub(super) fn knows(
        &mut self,
        of: &Region,
        cuts: Vec<(u32, Hash)>,
        gone: &Ranges,
    ) -> Result<get::Few<Piece>> {
        self.regions.remove(of);
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        match self.get.known(of, cuts, gone, list) {
            Ok(new) => Ok(new),
            Err(Error::Io(e)) => Err(e.into()),
            // It's another file by now, or they don't know what they say.
            Err(e) => {
                tracing::warn!("transfer {}: {e}", self.rec.id);
                self.get.unseek(of, list);
                let open = self.get.open.entry(of.files.start).or_default();
                open.wrong += 1;
                if open.wrong >= MAX_WRONG {
                    self.get.hold(of.files.clone(), Why::Changed, None, list)?;
                }
                Ok(Default::default())
            }
        }
    }
}

impl Node {
    /// Ask this device for more, and if there's a limit for all of them together, whoever got the
    /// least so far: or it would all go to those who are far away, as something of theirs comes at
    /// any time.
    pub(super) fn pump_peer(&self, peer: &PeerId) {
        let limit = self.inner.policy.limits().download;
        let (mut ready, mut lost) = (Vec::new(), Vec::new());
        {
            let mut st = self.inner.st.lock().unwrap();
            // Those of others can't ask for anything if nothing is left of it.
            let limited = {
                let mut buckets = self.inner.policy.buckets.lock().unwrap();
                let left = buckets.1.available(limit, Instant::now());
                left.is_some_and(|left| left > 0.0)
            };
            let going = st.transfers.going().filter(|t| {
                (limited || t.rec.peer == *peer)
                    && t.takes()
                    && t.is_moving()
                    && (!st.sessions(&t.rec.peer).is_empty() || t.swarm.is_some())
            });
            // They share the connections, and the speed they may have: the one with the least on the
            // way asks first, and of those the one that has waited longest, or one could take all
            // there is.
            let first = |t: &Transfer| match limited {
                true => t.had.max(st.had),
                false => t.load(),
            };
            let ids = going.map(|t| (first(t), t.turn, t.rec.id, t.rec.peer));
            let mut ids: Vec<_> = ids.collect();
            if ids.is_empty() {
                return;
            }
            ids.sort();
            let now = Instant::now();
            let st = &mut *st;
            let (mut load, mut full) = (st.load(), st.full());
            let mut paths: HashMap<PeerId, (Vec<Sess>, Vec<Lane>)> = HashMap::new();
            for (.., id, peer) in ids {
                let (sessions, lanes) = paths.entry(peer).or_insert_with(|| {
                    let sessions = st.sessions(&peer).to_vec();
                    let lanes = st.lanes(&mut load, &sessions, now);
                    (sessions, lanes)
                });
                // First of all the others: the sender has the most to do.
                let others = st.transfers.get(&id).map(|t| t.asks_others(now));
                for who in others.unwrap_or_default() {
                    let theirs = st.sessions(&who).to_vec();
                    let mut lanes = st.lanes(&mut load, &theirs, now);
                    if !lanes.is_empty() && lanes.iter().all(|l| l.silent) {
                        if let Some(t) = st.transfers.get_mut(&id) {
                            t.brings_nothing(&who, &theirs);
                        }
                        continue;
                    }
                    if self.pump_from(st, &id, who, (&theirs, &mut lanes), &mut full) {
                        lost.push(id);
                    }
                    // They may be asked for some of another transfer, too.
                    load.extend(lanes.iter().map(|l| (l.sess, (l.chunks, l.queued))));
                }
                let ours = (&sessions[..], &mut lanes[..]);
                if !sessions.is_empty() && self.pump_from(st, &id, peer, ours, &mut full) {
                    lost.push(id);
                }
                let quiet = |t: &Transfer| t.load() == 0 && t.regions.is_empty();
                let done = |t: &Transfer| !t.keeping && (!t.get.ready.is_empty() || quiet(t));
                ready.extend(st.transfers.get(&id).filter(|t| done(t)).map(|_| id));
            }
        }
        lost.iter().for_each(|id| self.went_on(id));
        ready.iter().for_each(|id| self.settle(id));
    }

    /// Ask the sender of one for more, or one of the others who are sent the same. Whether it waits now,
    /// as its list can't be read.
    fn pump_from(
        &self,
        st: &mut State,
        id: &TransferId,
        peer: PeerId,
        (sessions, lanes): (&[Sess], &mut [Lane]),
        full: &mut Full,
    ) -> bool {
        let (now, limit) = (Instant::now(), self.inner.policy.limits().download);
        let mut app = self.inner.policy.buckets.lock().unwrap();
        let Some(t) = st.transfers.get_mut(id) else {
            return false;
        };
        // They only send what was requested.
        let peer_limit = st.peers.get(&peer).and_then(|p| p.limits.download);
        let peer_bucket = st.peer_down.entry(peer).or_default();
        let allowance = tightest([
            app.1.available(limit, now),
            peer_bucket.available(peer_limit, now),
            t.bucket.available(t.rec.rate_limit, now),
        ]);
        let budget = allowance.map(|a| if a > 0.0 { a.ceil() as u64 } else { 0 });
        let had = t.load();
        let mut room = full.room(had);
        let limits = [limit, peer_limit, t.rec.rate_limit];
        if let Some(limit) = limits.into_iter().flatten().filter(|l| *l > 0).min() {
            // A disk there may hang, and what doesn't come counts too.
            let theirs = t.inflight.values().filter(|c| c.who == peer);
            let asked = theirs.map(|c| c.len).sum();
            room = room.min(limit.saturating_mul(SECONDS).saturating_sub(asked));
        }
        let before = t.rec.deal;
        let asks = t.asks(&self.inner.cfg, peer, lanes, budget, room);
        full.bytes += t.load() - had;
        let asks = asks.unwrap_or_else(|e| {
            t.lost_track(e);
            Asks::default()
        });
        let waits = t.rec.deal != before;
        t.tells_asked(&asks.said, |who, m| {
            let mut all = st.sessions.get(who).into_iter().flatten();
            if let Some(s) = all.find(|s| s.feats.said_hello()) {
                s.ctl.send(m);
            }
        });
        for (on, m) in asks.said {
            sessions[on].ctl.send(m);
        }
        for on in asks.late {
            sessions[on].speed.lock().unwrap().bench(now);
        }
        if asks.bytes > 0 {
            t.turn = Some(now);
            if limit.is_some() {
                // Who had nothing for a while doesn't get all of it now.
                st.had = t.had.max(st.had);
                t.had = st.had + asks.bytes;
            }
            let asked = asks.bytes as i64;
            app.1.charge(limit, asked, now);
            peer_bucket.charge(peer_limit, asked, now);
            t.bucket.charge(t.rec.rate_limit, asked, now);
        }
        drop(app);
        for (l, s) in lanes.iter_mut().zip(sessions) {
            if l.was_idle && l.chunks > 0 {
                l.was_idle = false;
                s.speed.lock().unwrap().asked(now);
            }
        }
        if waits {
            self.changed(st, id, &before);
        }
        waits
    }

    /// Ask for more of it.
    pub(super) fn pump_of(&self, id: &TransferId) {
        if let Some(peer) = self.with(id, |t| t.rec.peer) {
            self.pump_peer(&peer);
        }
    }

    /// What some files are made of.
    pub(super) fn on_cuts(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        of: Region,
        (cuts, not): (Vec<(u32, Hash)>, Vec<Not>),
    ) {
        let mut keepers = self.inner.changers.all();
        keepers.retain(|c| c.does().keep);
        let (all_sent, looks) = (!self.inner.cfg.dedup, self.inner.earlier.is_on());
        let new = self.deals(&id, |t| {
            if t.rec.peer != ctx.peer {
                return Vec::new();
            }
            t.get.all_sent = all_sent;
            let looks = |p: &Piece| !keepers.is_empty() || looks && p.len >= earlier::LEAST;
            t.hears_cuts(&of, cuts, &not, looks)
        });
        if let Some(new) = new.filter(|new| !new.is_empty()) {
            self.look_earlier(id, ctx.peer, new, move |node, not| {
                if keepers.is_empty() {
                    node.not_here(&id, &not);
                } else if !not.is_empty() {
                    node.seek(id, keepers, not);
                }
            });
        }
        self.settle(&id);
        self.pump_peer(&ctx.peer);
    }

    /// These don't come.
    pub(super) fn on_without(&self, ctx: &SessCtx, id: TransferId, what: Vec<At>, not: Vec<Not>) {
        let meant = self.meant(&self.inner.st.lock().unwrap(), &ctx.peer, &id);
        if let Some((own, true)) = meant {
            self.others_lost(&own, ctx, &what);
            return self.pump_of(&own);
        }
        self.deals(&id, |t| {
            if t.rec.peer == ctx.peer {
                t.hears_without(ctx.sid, &what, &not);
            }
        });
        self.settle(&id);
        self.pump_peer(&ctx.peer);
    }
}

// ----- what comes ----------------------------------------------------------------

impl Node {
    pub(super) fn on_pieces(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        (what, by): (Vec<At>, Vec<String>),
        data: Vec<u8>,
    ) -> Result<()> {
        let wire = data.len();
        let data = match &by[..] {
            [] => data,
            [zstd] if zstd == ZSTD => Zstd::unpack_now(&data)?,
            _ => {
                let [at] = what[..] else {
                    return Err(Error::protocol("modules change one piece at a time"));
                };
                self.on_packed(ctx, id, Packed { at, by, data });
                return Ok(());
            }
        };
        if data.len() as u64 != what.iter().map(|(_, len)| u64::from(*len)).sum::<u64>() {
            return Err(Error::protocol("those pieces have another length"));
        }
        self.came(ctx, id, what, data, wire, None);
        Ok(())
    }

    /// These, one after the other in `data`. Changed back from `wire` bytes, if that's until
    /// something is over: then they were noted when they came.
    pub(super) fn came(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        what: Vec<At>,
        data: Vec<u8>,
        wire: usize,
        unpacked: Option<&Goes>,
    ) {
        let (id, came) = {
            let mut st = self.inner.st.lock().unwrap();
            if unpacked.is_none() {
                st.arrived(ctx, data.len() as u64);
            }
            let all = st.full();
            let Some((id, other)) = self.meant(&st, &ctx.peer, &id) else {
                return;
            };
            let t = st.transfers.get_mut(&id);
            let Some(t) = t.filter(|t| t.takes()) else {
                return;
            };
            t.wire_bytes += wire as u64;
            t.raw_bytes += data.len() as u64;
            let from = other.then_some(ctx.peer);
            (id, t.comes(from, what, data, &all, unpacked))
        };
        match came {
            Some(came) => self.write_out(id, came),
            None => self.pump_of(&id),
        }
    }

    /// Write a piece to where it's wanted, if it's what it should be.
    pub(super) fn write(&self, to: Vec<get::Write>, data: &[u8]) -> Vec<Wrote> {
        let Some(first) = to.first() else {
            return Vec::new();
        };
        let _writing = self.inner.writing.read().unwrap();
        if self.is_shut_down() {
            return Vec::new();
        }
        let right = manifest::chunk_hash(data) == first.piece.hash;
        let write = |w: get::Write| {
            let at = w.piece.at - w.piece.start;
            let done = right.then(|| w.to.write(data, at, w.piece.turn));
            (w, done)
        };
        to.into_iter().map(write).collect()
    }

    /// Pieces that came together have been written, or couldn't be.
    pub(super) fn wrote(&self, id: TransferId, from: Option<PeerId>, all: Vec<Wrote>) {
        let every = self.inner.cfg.flush_every;
        if let Some(who) = from {
            self.others_gave(&id, &who, &all);
        }
        let is = |(w, how): &Wrote| matches!(how, Some(Ok(()))).then_some(w.piece);
        let new: Vec<_> = all.iter().filter_map(is).collect();
        let done = self.deals(&id, |t| (t.rec.peer, t.wrote(all, every, from.is_some())));
        let Some((peer, done)) = done else { return };
        for piece in &new {
            self.inner.earlier.note(&peer, piece, id);
        }
        if let Some(message) = done.said {
            self.emit(Event::Warning {
                id: Some(id),
                peer: None,
                message,
            });
        }
        self.emit_progress(id, done.progress);
        if done.keep {
            self.keep(id, false);
        }
        self.pump_of(&id);
    }

    /// A piece that didn't have to be sent.
    pub(super) fn found(&self, id: &TransferId, at: u64, data: &[u8]) {
        let to = self.with(id, |t| t.finds(at, data.len() as u32));
        let wrote = self.write(to.unwrap_or_default(), data);
        if !wrote.is_empty() {
            self.wrote(*id, None, wrote);
        }
    }
}

impl Transfer {
    /// These came. What's to be written now.
    pub(super) fn comes(
        &mut self,
        from: Option<PeerId>,
        what: Vec<At>,
        data: Vec<u8>,
        all: &Full,
        unpacked: Option<&Goes>,
    ) -> Option<Came> {
        let came = self.expects(from, what, data, all, unpacked)?;
        self.line.add(came, all)
    }

    /// This has to be changed back first. If someone has to begin with that, it's until what comes
    /// back is over.
    pub(super) fn comes_packed(&mut self, packed: Packed, all: &Full) -> Option<Goes> {
        let (at, len) = packed.at;
        // It takes up as much as it is now, or will be.
        let size = u64::from(len).max(packed.data.len() as u64);
        let asked = self.inflight.get(&at).map_or(0, |of| of.len);
        let stays = all.takes(self.load(), asked, size);
        self.inflight.remove(&at);
        if self.get.pieces.place(at) != Some(Where::Asked) || self.line.unpacked.contains_key(&at) {
            return None;
        }
        if !stays {
            self.get.pieces.put(at, Where::Todo);
            return None;
        }
        self.line.unpack(packed, size)
    }

    /// That couldn't be done. Whether someone waits for it.
    pub(super) fn stays_packed(&mut self, at: u64, goes: &Goes) -> bool {
        let waits = self.line.is_unpacked(&at, goes);
        if waits && self.get.pieces.place(at) == Some(Where::Asked) {
            self.get.pieces.put(at, Where::Todo);
        }
        waits
    }

    /// A piece was found here: where to write it, if it's still looked for.
    pub(super) fn finds(&mut self, at: u64, len: u32) -> Vec<get::Write> {
        let mut to = match self.get.pieces.place(at) {
            Some(Where::Seeking) => self.places(at, len),
            _ => Vec::new(),
        };
        to.iter_mut().for_each(|w| w.copied = true);
        to
    }

    /// Where to write this one.
    fn places(&mut self, at: u64, len: u32) -> Vec<get::Write> {
        let dir = self.staging_dir().filter(|_| self.folder == Folder::There);
        dir.map_or_else(Vec::new, |dir| self.get.expects(at, len, &dir))
    }

    /// If there's no room for all that came, then only for what was asked for. It may be there twice,
    /// if it was given up in between.
    pub(super) fn only_asked(
        &self,
        what: Vec<At>,
        data: Vec<u8>,
        all: &Full,
    ) -> (Vec<At>, Vec<u8>) {
        let mut seen = HashSet::new();
        let asked = what.iter().map(|&(at, len)| {
            let of = self.inflight.get(&at).map_or(0, |of| of.len);
            let is = u64::from(len) <= of && seen.insert(at);
            if is {
                len as usize
            } else {
                0
            }
        });
        let asked: Vec<_> = asked.collect();
        let room = asked.iter().sum::<usize>() as u64;
        if all.takes(self.load(), room, data.len() as u64) {
            return (what, data);
        }
        tracing::debug!("more of {} comes than can be written", self.rec.id);
        let (mut from, mut now, mut some) = (0, Vec::new(), Vec::new());
        for ((at, len), most) in what.into_iter().zip(asked) {
            let its = data.get(from..from + most).unwrap_or_default();
            if !its.is_empty() {
                now.push((at, len));
                some.extend_from_slice(its);
            }
            from += len as usize;
        }
        (now, some)
    }

    /// Where to write what came. Nothing if nobody wants it.
    fn expects(
        &mut self,
        from: Option<PeerId>,
        mut what: Vec<At>,
        mut data: Vec<u8>,
        all: &Full,
        unpacked: Option<&Goes>,
    ) -> Option<Came> {
        if let Some(goes) = unpacked {
            if !self.line.is_unpacked(&what.first()?.0, goes) {
                return None;
            }
        } else {
            (what, data) = self.only_asked(what, data, all);
        }
        let one = |(at, len)| (at, len, self.expects_one(at, len));
        let expected: Vec<Expected> = what.into_iter().map(one).collect();
        let wanted = expected.iter().filter(|(.., to)| !to.is_empty());
        let wanted = wanted.map(|(_, len, _)| u64::from(*len)).sum::<u64>();
        if let Some(s) = self.swarm.as_mut().filter(|_| from.is_some()) {
            s.got += wanted;
        }
        (wanted > 0).then_some(Came {
            from,
            expected,
            data,
        })
    }

    pub(super) fn expects_one(&mut self, at: u64, len: u32) -> Vec<get::Write> {
        self.inflight.remove(&at);
        let to = self.places(at, len);
        // It's something else, or there's no place for it now.
        if to.is_empty() && self.get.pieces.place(at) == Some(Where::Asked) {
            self.get.pieces.put(at, Where::Todo);
        }
        to
    }

    /// `others`: the sender has nothing to do with it.
    pub(super) fn wrote(
        &mut self,
        all: impl IntoIterator<Item = Wrote>,
        every: u64,
        others: bool,
    ) -> Outcome {
        self.notes(all, every, others).unwrap_or_else(|e| {
            self.lost_track(e);
            Outcome::default()
        })
    }

    fn notes(
        &mut self,
        all: impl IntoIterator<Item = Wrote>,
        every: u64,
        others: bool,
    ) -> Result<Outcome> {
        let mut out = Outcome::default();
        let Some(list) = self.list.as_ref().filter(|_| self.is_open()) else {
            return Ok(out);
        };
        let mut wrong = None;
        for (w, how) in all {
            let Piece { at, file, len, .. } = w.piece;
            match how {
                Some(Ok(())) => {
                    if self.get.wrote(&w, list)?.is_none() {
                        // Into what was closed or deleted meanwhile.
                        self.get.not_written(&w.piece);
                        continue;
                    }
                    let bytes = at..at + u64::from(len);
                    if w.copied {
                        self.copied.insert(bytes.clone());
                    }
                    self.news.insert(bytes);
                    self.looked = 0;
                }
                // Something newer was written before it.
                Some(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                    self.get.not_written(&w.piece)
                }
                Some(Err(e)) => {
                    self.get.not_written(&w.piece);
                    // It may never work again, though a new one would.
                    self.get.open.entry(file).or_default().close();
                    wrong.get_or_insert((file, e));
                }
                None if w.copied || others => self.get.not_written(&w.piece),
                None => {
                    let name = list.get(file)?.entry.path;
                    out.said = Some(format!("A part of \"{name}\" arrived damaged."));
                    if self.get.is_wrong(&w.piece, list)? >= MAX_WRONG {
                        self.get.hold(file..file + 1, Why::Changed, None, list)?;
                    }
                }
            }
        }
        if let Some((file, e)) = wrong {
            self.not_saved(file, e, false)?;
        }
        let much = |o: &get::Open| o.came >= every;
        out.keep = !self.keeping && (self.finishes() || self.get.open.values().any(much));
        out.progress = self.more();
        Ok(out)
    }

    /// Files finish together, or once nothing more comes, or one has waited for that for a while.
    fn finishes(&self) -> bool {
        let more = !self.inflight.is_empty() || self.line.count() > 0;
        let ready = &self.get.ready;
        let long = |f: &u64| {
            let since = self.get.open.get(f).and_then(|o| o.since);
            since.is_none_or(|since| since.elapsed() > SAVE_AFTER)
        };
        ready.len() >= FINISH_TOGETHER || !more && !ready.is_empty() || ready.iter().any(long)
    }

    /// How far it is, unless that was just said.
    pub fn more(&mut self) -> Option<(u64, u64)> {
        let now = Instant::now();
        let last = self.last_progress;
        self.untold = last.is_some_and(|t| now.duration_since(t) < TELL_EVERY);
        if self.untold {
            return None;
        }
        self.last_progress = Some(now);
        Some((self.done().1, self.wanted().bytes))
    }

    /// A file couldn't be written, or `placed` where it belongs: it's only this one, or all of it
    /// has to wait.
    pub(super) fn not_saved(&mut self, file: u64, e: io::Error, placed: bool) -> Result<()> {
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        let name = list.get(file)?.entry.path;
        tracing::warn!("\"{name}\" of {}: {e}", self.rec.id);
        if let Some(why) = why_only(&e, placed) {
            let why = format!("\"{name}\" can't be saved here: {why}.");
            let one = file..file + 1;
            return self.get.hold(one, Why::Unsaved, Some(why), list);
        }
        if e.kind() == ErrorKind::NotFound {
            // Someone deleted it, or its drive is away: that shows, however many more fail until then.
            let shows = self.looking || self.look_at.is_some();
            if self.folder != Folder::There && shows {
                return Ok(());
            }
            if self.folder == Folder::There {
                self.folder = Folder::Unknown;
            }
            match self.looked {
                0 => self.look_now(),
                _ => self.look_later(),
            }
            self.looked = self.looked.max(1);
            return Ok(());
        }
        let dir = self.rec.dest.clone().unwrap_or_default();
        self.waits_for(&e, &dir);
        Ok(())
    }

    /// Nothing can be saved in this folder now.
    fn waits_for(&mut self, e: &io::Error, dir: &Path) {
        let dir = dir.display();
        let full = fsio::is_storage_full(e);
        self.rec.why = Some(match e.kind() {
            _ if full => format!("There isn't enough free space in {dir}."),
            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem => {
                format!("FileShare isn't allowed to save in {dir}.")
            }
            ErrorKind::NotFound => format!("The folder {dir} isn't there."),
            _ => format!("Nothing can be saved in {dir}: {e}."),
        });
        self.rec.deal.wait(Waits::FULL, full);
        self.rec.deal.wait(Waits::PLACE, !full);
        self.look_later();
    }
}

/// A file can't get its place as its folder is closed to us. The one that all are received in isn't.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct ItsFolder(io::Error);

/// Asks the disk whether that's why a file couldn't be moved.
fn if_its_folder(e: io::Error, from: &Path, to: &Path) -> io::Error {
    let all = from.parent().and_then(|staging| staging.parent());
    let its = to.parent().filter(|dir| Some(*dir) != all);
    let closed = e.kind() == ErrorKind::PermissionDenied && its.is_some_and(|dir| dir.exists());
    match closed {
        true => io::Error::new(e.kind(), ItsFolder(e)),
        false => e,
    }
}

/// What's wrong with this file, unless it may be so with all of them.
fn why_only(e: &io::Error, placed: bool) -> Option<&'static str> {
    let its = || e.get_ref().is_some_and(|e| e.is::<ItsFolder>());
    match e.kind() {
        ErrorKind::FileTooLarge => Some("it's larger than any file on that disk can be"),
        _ if !placed => None,
        ErrorKind::InvalidFilename => Some("its name is too long for that disk"),
        ErrorKind::NotADirectory | ErrorKind::AlreadyExists => {
            Some("there's a file where its folder belongs")
        }
        ErrorKind::PermissionDenied if its() => {
            Some("FileShare isn't allowed to write to its folder")
        }
        _ => None,
    }
}

// ----- making it safe, and putting it in its place ----------------------------------

/// A file on its way to its place.
#[derive(Debug)]
struct Move {
    of: Listed,
    from: PathBuf,
    to: Spot,
}

/// What became of that: whether nothing else was there.
type Moved = (Move, io::Result<bool>);

impl Transfer {
    /// A file was moved to where it belongs.
    pub(super) fn has_place(&mut self, of: &Listed, at: &Path) {
        if self.is_open() || !self.unwanted {
            let other = self.place_of(of).is_none_or(|usual| usual != at);
            self.get.placed(of.index, other.then(|| at.to_path_buf()));
        }
    }

    /// Or it's still where it was.
    pub(super) fn has_no_place(&mut self, file: u64) {
        if self.is_open() {
            self.get.changed |= self.get.got.moving.remove(&file).is_some();
        }
    }

    /// What to make safe now. Nothing if that's being done.
    pub(super) fn starts_keeping(&mut self, all: bool, every: u64) -> Option<Vec<Unsafe>> {
        let dir = self.staging_dir()?;
        if !self.keeps() {
            return None;
        }
        let finish = all || self.finishes();
        let some = self.get.unsafe_ones((all, finish), every, &dir);
        self.keeping = !some.is_empty();
        self.keeping.then_some(some)
    }

    /// It's possible right now, as far as that's known.
    fn keeps(&self) -> bool {
        let waits = self.rec.deal.mine.waits;
        let wrong = waits.has(Waits::PLACE) || waits.has(Waits::FULL);
        let busy = self.keeping || self.looking;
        self.takes() && !busy && self.folder == Folder::There && !wrong
    }

    /// Something may have to be made safe by now.
    pub fn is_due(&self) -> bool {
        let long = |o: &get::Open| o.since.is_some_and(|s| s.elapsed() > SAVE_AFTER);
        self.keeps() && (self.finishes() || self.get.open.values().any(long))
    }

    /// Nothing of it is open while it waits: its drive can be taken out.
    pub(super) fn rests(&mut self) {
        if !self.is_moving() && !self.keeping {
            self.get.open.values_mut().for_each(get::Open::close);
        }
    }

    /// What became of making some of it safe: which files are to have their place now.
    pub(super) fn kept(&mut self, all: Result<impl IntoIterator<Item = Kept>, String>) -> Vec<u64> {
        if !self.is_open() {
            self.keeping = false;
            return Vec::new();
        }
        let done = match all {
            Ok(all) => self.secures(all),
            Err(e) => Err(Error::Other(e)),
        };
        let mut secured = done.unwrap_or_else(|e| {
            self.lost_track(e);
            Secured::default()
        });
        if self.folder != Folder::There {
            secured.whole.clear();
        }
        self.keeping = !secured.whole.is_empty();
        secured.whole
    }

    fn secures(&mut self, all: impl IntoIterator<Item = Kept>) -> Result<Secured> {
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        let mut secured = self.get.kept(all, list)?;
        if let Some((file, e)) = secured.failed.take() {
            self.not_saved(file, e, false)?;
        }
        Ok(secured)
    }
}

impl Node {
    /// Make sure that what's here stays, and give files that are all here their place. `all`: also
    /// what's better done with what comes next.
    pub(super) fn keep(&self, id: TransferId, all: bool) {
        self.apart(("keep", id, all), |node, (_, id, all)| {
            let every = node.inner.cfg.flush_every;
            let some = node.with(&id, |t| {
                let some = t.starts_keeping(all, every)?;
                // What's noted is about files that have to be known then.
                let list = t.list.as_ref().filter(|_| !t.rec.listed);
                Some((some, list.map(|l| l.path().to_path_buf())))
            });
            let Some((some, list)) = some.flatten() else {
                node.with(&id, Transfer::rests);
                return;
            };
            let kept = {
                let _writing = node.inner.writing.read().unwrap();
                if node.is_shut_down() {
                    return;
                }
                match list.map(|at| list::sync(&at)).transpose() {
                    Ok(_) => Ok(staged::keep(some)),
                    Err(e) => Err(e.to_string()),
                }
            };
            node.then(("kept", id, kept), |node, (_, id, kept)| {
                node.kept(id, kept);
            });
        });
    }

    fn kept(&self, id: TransferId, kept: Result<Vec<Kept>, String>) {
        let secured = self.deals(&id, |t| {
            let open = t.is_open();
            let whole = t.kept(kept);
            if open && whole.is_empty() {
                t.stale |= t.save(&self.inner.store).is_err();
            }
            whole
        });
        let Some(whole) = secured else { return };
        match whole.is_empty() {
            true => self.is_kept(&id),
            false => self.give_places(id, whole),
        }
    }

    /// What else there was to do may have waited for that.
    pub(super) fn is_kept(&self, id: &TransferId) {
        self.with(id, Transfer::rests);
        self.settles(&mut self.inner.st.lock().unwrap(), id);
        self.settle(id);
        self.pump_of(id);
    }

    /// Move these to where they belong. The disk may take its time for that: others go on
    /// meanwhile, and may end the transfer.
    fn give_places(&self, id: TransferId, whole: Vec<u64>) {
        let wanted = self.with(&id, |t| {
            let (list, dest) = (t.list.as_ref()?, t.rec.dest.clone()?);
            let all: Result<Vec<_>> = whole.iter().map(|f| list.get(*f)).collect();
            Some((all.ok()?, t.staging_dir()?, dest))
        });
        let Some((mut all, staging, dest)) = wanted.flatten() else {
            return self.moved(id, Vec::new(), Vec::new());
        };
        // A folder that's there already is another one: this one gets another name.
        let known = self.with(&id, |t| t.get.got.tops.clone());
        let (known, mut new) = (known.unwrap_or_default(), BTreeMap::new());
        let (mut held, mut later) = (Vec::new(), Vec::new());
        for of in &all {
            let Some((top, _)) = of.entry.path.split_once('/') else {
                continue;
            };
            if known.contains_key(top) || new.contains_key(top) || later.iter().any(|l| l == top) {
                continue;
            }
            let spot = loop {
                match Spot::at(&dest.join(top)) {
                    // Another of these may have it, if they differ only in capitals: with the next.
                    None if held.is_empty() => std::thread::sleep(Duration::from_millis(5)),
                    spot => break spot,
                }
            };
            let Some(spot) = spot else {
                later.push(top.to_string());
                continue;
            };
            let name = spot.path().file_name().unwrap_or_default();
            new.insert(top.to_string(), name.to_string_lossy().into_owned());
            held.push(spot);
        }
        let waits = |of: &Listed| {
            let top = of.entry.path.split_once('/');
            top.is_some_and(|(top, _)| later.iter().any(|l| l == top))
        };
        all.retain(|of| !waits(of));
        let to = self.with(&id, |t| {
            if !new.is_empty() {
                t.get.got.tops.extend(new);
                t.get.changed = true;
                t.save(&self.inner.store)?;
            }
            let to = all.iter().map(|of| t.place_of(of));
            Ok::<_, Error>(to.collect::<Vec<_>>())
        });
        let to = match to {
            None => return,
            Some(Ok(to)) => to,
            Some(Err(e)) => {
                self.deals(&id, |t| t.lost_track(e));
                return self.moved(id, Vec::new(), Vec::new());
            }
        };
        let all = all.into_iter().zip(to);
        let all = all.map(|(of, to)| (staging.join(staged::part_name(of.index)), of, to));
        let all: Vec<_> = all.collect();
        let spots = fsio::as_it_waits(&all, |(from, _, to)| {
            let to = to.as_ref().ok_or(ErrorKind::InvalidFilename)?;
            // Or a folder would be made where its drive belongs.
            if !from.exists() {
                return Err(ErrorKind::NotFound.into());
            }
            to.parent().map_or(Ok(()), std::fs::create_dir_all)?;
            Ok::<_, io::Error>(Spot::at(to))
        });
        drop(held);
        let (mut moves, mut failed) = (Vec::new(), Vec::new());
        for ((from, of, _), spot) in all.into_iter().zip(spots) {
            match spot {
                // Another one has it for the moment: with the next.
                Ok(None) => {}
                Ok(Some(to)) => moves.push(Move { of, from, to }),
                Err(e) => failed.push((of.index, e)),
            }
        }
        // First of all where they go is noted, so that they're found there.
        let noted = self.with(&id, |t| {
            for m in &moves {
                let to = One(m.to.path().to_path_buf());
                t.get.got.moving.insert(m.of.index, to);
            }
            t.get.changed = true;
            t.save(&self.inner.store)?;
            Ok::<_, Error>(t.get.staging.clone())
        });
        let staging = match noted {
            None => return,
            Some(Ok(staging)) => staging,
            Some(Err(e)) => {
                self.deals(&id, |t| {
                    moves
                        .iter()
                        .for_each(|m| _ = t.get.got.moving.remove(&m.of.index));
                    t.lost_track(e);
                });
                return self.moved(id, Vec::new(), failed);
            }
        };
        self.then(
            ("move", id, moves, failed),
            move |node, (_, id, moves, failed)| {
                let writing = node.inner.writing.read().unwrap();
                if node.is_shut_down() {
                    return;
                }
                let moved = node.move_all(moves, &staging);
                drop(writing);
                node.then(
                    ("moved", id, moved, failed),
                    |node, (_, id, moved, failed)| {
                        node.moved(id, moved, failed);
                    },
                );
            },
        );
    }

    fn move_all(&self, moves: Vec<Move>, staging: &staged::Staging) -> Vec<Moved> {
        let cancelled = || staging.over.load(Ordering::SeqCst);
        let over = || cancelled() || self.is_shut_down();
        let mut moved = fsio::as_it_waits(&moves, |m| {
            let mut there = match over() {
                true => Ok(false),
                false => match m.to.fill(&m.from, &over) {
                    Err(_) if over() => Ok(false),
                    Err(e) => Err(if_its_folder(e, &m.from, m.to.path())),
                    Ok(there) => Ok(there.is_some()),
                },
            };
            // To another disk that takes a while. Only what nobody wants any more: at the end of
            // FileShare it's noted as being there.
            if matches!(there, Ok(true)) && cancelled() {
                let _ = std::fs::remove_file(m.to.path());
                there = Ok(false);
            }
            if let Ok(true) = there {
                fsio::apply_metadata(m.to.path(), m.of.entry.mode, m.of.entry.mtime);
            }
            there
        });
        // Before it's said that they're there. The folders they're in may be new too.
        let mut dirs = HashSet::new();
        for m in &moves {
            for dir in m.to.path().ancestors().skip(1) {
                dirs.insert(dir.as_os_str());
            }
        }
        let sync = |dir: &&_| fsio::sync_dir(Path::new(dir));
        let safe = fsio::at_once(&Vec::from_iter(dirs), sync).into_iter();
        if let Err(e) = safe.collect::<io::Result<()>>() {
            // Those that may be back where they were after a crash go there now, and are moved again.
            let all = moves.iter().zip(&mut moved);
            for (m, how) in all.filter(|(_, how)| matches!(how, Ok(true))) {
                let _ = std::fs::rename(m.to.path(), &m.from);
                *how = Err(e.kind().into());
            }
        }
        moves.into_iter().zip(moved).collect()
    }

    fn moved(&self, id: TransferId, moved: Vec<Moved>, mut failed: Vec<(u64, io::Error)>) {
        let mut done = Vec::new();
        let ended = self.deals(&id, |t| {
            t.keeping = false;
            for (Move { of, to, .. }, how) in moved {
                let at = to.path().to_path_buf();
                match how {
                    Ok(true) => {
                        t.has_place(&of, &at);
                        done.push((of, at));
                    }
                    how => {
                        // At the end of FileShare it may be there: that's looked at then.
                        if !self.is_shut_down() {
                            t.has_no_place(of.index);
                        }
                        failed.extend(how.err().map(|e| (of.index, e)));
                    }
                }
            }
            for (file, e) in failed {
                if !t.is_open() {
                    break;
                }
                if let Err(e) = t.not_saved(file, e, true) {
                    t.lost_track(e);
                }
            }
            t.stale = true;
            (!t.is_open()).then_some(t.unwanted)
        });
        // It was ended meanwhile.
        match ended.flatten() {
            Some(true) => self.delete_placed(&id, done),
            ended => {
                for (of, path) in done {
                    let index = of.index;
                    self.emit(Event::FileCompleted { id, index, path });
                }
                if ended.is_some() {
                    self.emit_update(&id);
                }
            }
        }
        self.is_kept(&id);
    }

    /// Whether it's complete by now, or nothing is left but what can't be had.
    pub(super) fn settle(&self, id: &TransferId) {
        if self.deals(id, Transfer::settles) == Some(true) {
            self.keep(*id, false);
        }
    }
}

impl Transfer {
    /// Whether something has to be made safe.
    pub(super) fn settles(&mut self) -> bool {
        if !self.takes() || !self.rec.listed || self.keeping {
            return self.is_due();
        }
        let files = self.rec.files;
        if self.get.is_all(files) {
            self.wants();
            self.rec.deal.say(Says::Has);
            return false;
        }
        let get = &self.get;
        let quiet = self.regions.is_empty() && get.pieces.is_empty() && get.ready.is_empty();
        let stuck = quiet && get.is_stuck(files);
        // Or others are wanted by now.
        self.rec.deal.wait(Waits::FILES, stuck);
        if stuck {
            self.rec.why = Some(self.why_held());
        }
        self.is_due()
    }
}

// ----- when something is wrong ------------------------------------------------------

/// What's looked for, and whether something is written to see if that works.
#[derive(Debug)]
pub(super) struct Look {
    staging: PathBuf,
    dest: PathBuf,
    there: bool,
    moving: get::Moving,
    tries: bool,
    pub(super) begun: get::Begun,
}

/// How much is written to see whether there's room again.
const TRY: usize = 4 << 20;

fn tries(dest: &Path) -> io::Result<()> {
    let at = dest.join(format!(
        ".fileshare-{:x}.try",
        getrandom::u64().unwrap_or(0)
    ));
    let write = || {
        use std::io::Write as _;
        let mut file = File::create(&at)?;
        // Some file systems have room for any number of zeros.
        let mut some = vec![0; TRY];
        let _ = getrandom::fill(&mut some);
        file.write_all(&some)?;
        file.sync_all()
    };
    let done = write();
    let _ = std::fs::remove_file(&at);
    done
}

impl Node {
    /// See whether what a transfer needs is there, and what came so far.
    pub(super) fn look(&self, id: TransferId) {
        let look = self.deals(&id, |t| Some((t.looks()?, t.get.staging.drives.clone())));
        let Some((look, drives)) = look.flatten() else {
            return;
        };
        self.apart(("look", id, look), move |node, (_, id, look)| {
            let mut away = drives.away(&look.dest);
            // Its user goes on without the drive, if it can be saved there nevertheless: it may not be
            // one any more. All that's on it is only forgotten then.
            let without = !look.there && away.is_some() && look.dest.exists();
            if without && tries(&look.dest).is_ok() {
                drives.forget(&look.dest);
                node.forget_drive(&look.dest);
                away = None;
            }
            let found = Found::at(&drives, &look.staging, &look.moving);
            let tried = match look.tries && found.within {
                true => tries(&look.dest),
                false if away.is_some() || look.there && !found.within => {
                    Err(ErrorKind::NotFound.into())
                }
                false => Ok(()),
            };
            let found = (found, look.begun);
            node.then(("looked", id, found, tried, away), |node, all| {
                let (_, id, found, tried, away) = all;
                node.looked(id, found, tried, away);
            });
        });
    }

    fn looked(
        &self,
        id: TransferId,
        found: (Found, get::Begun),
        tried: io::Result<()>,
        away: Option<PathBuf>,
    ) {
        let done = self.deals(&id, |t| t.looked(found, tried, away, &self.inner.store));
        for (of, path) in done.unwrap_or_default() {
            fsio::apply_metadata(&path, of.entry.mode, of.entry.mtime);
            let index = of.index;
            self.emit(Event::FileCompleted { id, index, path });
        }
        self.settle(&id);
        self.pump_of(&id);
    }
}

impl Transfer {
    /// What to look for. Nothing if someone is at it, or it moves.
    pub(super) fn looks(&mut self) -> Option<Look> {
        if self.looking || !self.takes() || self.keeping {
            return None;
        }
        if self.folder == Folder::New {
            self.starts_over();
        }
        if self.folder == Folder::New {
            return None;
        }
        let begun = self.list.as_ref().map(|list| self.get.begun(list))?;
        let begun = begun.map_err(|e| self.lost_track(e)).ok()?;
        let waits = self.rec.deal.mine.waits;
        let look = Look {
            staging: self.staging_dir()?,
            dest: self.rec.dest.clone()?,
            there: (self.rec.there || self.rec.staged) && !self.anyway,
            moving: self.get.got.moving.clone(),
            tries: waits.has(Waits::FULL) || waits.has(Waits::PLACE),
            begun,
        };
        (self.looking, self.look_at) = (true, None);
        Some(look)
    }

    /// Nobody knows what there should be: only what was saved counts.
    pub(super) fn starts_over(&mut self) {
        self.nothing_comes(|_| true);
        let done = self.list.as_ref().map(|list| self.get.starts_over(list));
        match done.transpose() {
            Ok(_) => self.folder = Folder::Unknown,
            Err(e) => self.lost_track(e),
        }
    }

    /// What came of that. Files that have their place by now come back.
    pub(super) fn looked(
        &mut self,
        (found, begun): (Found, get::Begun),
        tried: io::Result<()>,
        away: Option<PathBuf>,
        store: &FsStore,
    ) -> Vec<(Listed, PathBuf)> {
        self.looking = false;
        // It was about something else if it's to be started over by now.
        if !self.takes() || self.folder == Folder::New {
            return Vec::new();
        }
        if let Err(e) = tried {
            let dir = self.rec.dest.clone().unwrap_or_default();
            self.waits_for(&e, &dir);
            if let Some(at) = away {
                self.rec.why = Some(Error::Away(at).to_string() + ".");
            }
            return Vec::new();
        }
        let done = match self.is_there(found, begun) {
            Ok(done) => done,
            Err(e) => {
                self.lost_track(e);
                return Vec::new();
            }
        };
        if std::mem::take(&mut self.anyway) {
            self.rec.there = false;
            self.get.staging.there.store(false, Ordering::SeqCst);
        }
        self.folder = Folder::There;
        self.rec.drives = self.get.staging.drives.waited();
        let waits = [Waits::FULL, Waits::PLACE, Waits::MODULE];
        waits.iter().for_each(|w| _ = self.rec.deal.wait(*w, false));
        // Before any of what's gone comes again: it would count as safe after a restart, and only some
        // of it be there.
        if self.get.changed {
            self.save(store).unwrap_or_else(|e| self.lost_track(e));
        }
        done
    }

    /// Take over what was found, and forget what wasn't. What's in its place by now comes back.
    fn is_there(&mut self, found: Found, begun: get::Begun) -> Result<Vec<(Listed, PathBuf)>> {
        let list = self.list.as_ref().ok_or_else(no_transfer)?;
        let mut done = Vec::new();
        for (file, least) in begun {
            // It goes on without this one by now.
            if self.get.got.left.has(file) {
                continue;
            }
            let part = found.parts.get(&file);
            if part.is_some_and(|len| *len >= least) {
                self.get.found(&list.get(file)?);
            } else if found.placed.contains(&file) {
                let at = self.get.got.moving.get(&file).map(|at| at.0.clone());
                done.push((list.get(file)?, at.unwrap_or_default()));
            } else {
                self.get.lose_files(file..file + 1, list)?;
            }
        }
        if !found.folder {
            // It's made again.
            self.get.staging.made.store(false, Ordering::SeqCst);
        }
        for (of, at) in &done {
            let other = self.place_of(of).is_none_or(|usual| usual != *at);
            self.get.placed(of.index, other.then(|| at.clone()));
        }
        // Nothing moves while it's looked at.
        self.get.changed |= !self.get.got.moving.is_empty();
        self.get.got.moving.clear();
        self.stale = true;
        Ok(done)
    }

    /// Why nothing more comes.
    fn why_held(&self) -> String {
        let held = self.get.held.iter();
        let first = held.clone().find_map(|(file, (_, why, what))| {
            if let Some(what) = what {
                return Some(what.clone());
            }
            let of = self.list.as_ref()?.get(*file).ok()?;
            Some(shown::why_not(&of.entry.path, *why))
        });
        let first = first.unwrap_or_else(|| "Some files can't be had right now.".into());
        match self.get.holds() {
            0 | 1 => first,
            n => format!("{first} The same goes for {} more.", n - 1),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        drives::Drives,
        engine::{asked::What, list::Entry, rules::Deal},
        store::Record,
    };

    /// It waits for files, and the disk with their list just fails: it's still said that it waits.
    #[test]
    fn what_cannot_be_had_is_said_even_if_nobody_can_tell_which() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let at = dir.path().join("list");
        let mut list = List::new(at.clone())?;
        list.push(list::Entry {
            path: "a".into(),
            size: 1,
            mtime: None,
            mode: None,
        })?;
        list.save()?;
        let rec = Record::new(TransferId([1; 16]), PeerId([1; 32]), Deal::give());
        let mut t = Transfer::new(rec, &Drives::default());
        t.get.hold(0..1, Why::Away, None, &list)?;
        t.list = Some(List::open(at.clone(), Some(1))?);
        std::fs::remove_file(at)?;
        assert!(!t.why_held().is_empty());
        Ok(())
    }

    fn received(pages: u64) -> Transfer {
        let deal = Deal::take(Deal::give().mine).unwrap();
        let rec = Record::new(TransferId([1; 16]), PeerId([1; 32]), deal);
        let mut t = Transfer::new(rec, &Drives::default());
        (t.pages, t.rec.files, t.rec.bytes) = (pages, 99, 99);
        t
    }

    /// Their next page couldn't be saved, or came while it was paused. By the time that all are asked
    /// for once more, some of the others still wait to be sent, and come before it. They're of no use
    /// then, so they have to be asked for again, or it would wait for them for ever.
    #[test]
    fn pages_that_come_too_early_are_asked_for_again() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut theirs = List::new(dir.path().join("theirs"))?;
        for n in 0..20 {
            theirs.push(Entry {
                path: format!("{n:0200}"),
                size: 1,
                mtime: None,
                mode: None,
            })?;
        }
        theirs.save()?;
        let mut t = received(theirs.pages());
        let mut list = List::new(dir.path().join("ours"))?;
        list.add(&theirs.raw(0)?.unwrap())?;
        t.list = Some(list);
        let (ctl, mut said) = Ctl::new();
        let asked = Asked::default();
        let mut asks = |t: &mut Transfer| {
            t.next_pages(1, &ctl);
            while let Ok((Msg::GetList { id, page }, _)) = said.try_recv() {
                asked.add([(id, What::Page(page))]).unwrap();
            }
        };
        let sends = || match asked.next(|_| Duration::ZERO).ok()?.what {
            What::Page(page) => Some((page, theirs.raw(page).unwrap().unwrap())),
            _ => None,
        };
        asks(&mut t);
        let (first, data) = sends().unwrap();
        t.nothing_comes(|_| true);
        assert_eq!(t.hears_page((1, &ctl), first, &data), None);
        asks(&mut t);
        while let Some((page, data)) = sends() {
            t.hears_page((1, &ctl), page, &data);
            asks(&mut t);
        }
        assert!(theirs.pages() > PAGES && t.is_listed());
        Ok(())
    }

    /// They don't come, although the session lasts: it's asked for them on another one after a while,
    /// however often it's looked at until then.
    #[tokio::test(start_paused = true)]
    async fn pages_that_do_not_come_are_asked_for_elsewhere() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut t = received(2);
        t.list = Some(List::new(dir.path().join("list"))?);
        let all = [1, 2].map(session);
        let since = Instant::now();
        while t.page_from.is_none_or(|(on, _)| on == 1) {
            if let Some(s) = t.asks_pages_on(&all) {
                t.next_pages(s.id, &s.ctl);
            }
            assert!(since.elapsed() < PATIENCE * 2);
            tokio::time::advance(Duration::from_millis(500)).await;
        }
        assert!(since.elapsed() > PATIENCE);
        Ok(())
    }

    fn session(id: u64) -> Sess {
        let feats = Feats::default();
        feats.hello.store(true, Ordering::Relaxed);
        Sess {
            id,
            ctl: Ctl::new().0,
            info: LinkInfo {
                transport: "mem".into(),
                remote: String::new(),
                relayed: false,
                via: None,
            },
            close: watch::channel(false).0,
            asked: Arc::default(),
            feats: Arc::new(feats),
            probe_ack: Arc::default(),
            taken: Arc::default(),
            speed: Arc::default(),
            since: Instant::now(),
            used: Instant::now(),
            probe: None,
        }
    }

    /// Its user doesn't want a file any more that a module changes the pieces of. What was asked for of
    /// it comes nevertheless, and then nothing of it is on its way: or it would count for ever, and
    /// with many of them nothing else would be asked for.
    #[test]
    fn what_comes_packed_and_nobody_wants_is_not_waited_for() {
        let mut t = received(1);
        t.rec.deal.say(Says::Takes);
        let now = Instant::now();
        let of = InFlight {
            at: now,
            due: now,
            waited: Duration::ZERO,
            who: t.rec.peer,
            sess: 1,
            len: 9,
        };
        t.inflight.insert(0, of);
        let packed = Packed {
            at: (0, 9),
            by: vec!["one".into()],
            data: vec![0; 9],
        };
        let mut all = Full::default();
        all.bytes = t.load();
        assert!(t.comes_packed(packed, &all).is_none());
        assert_eq!((t.inflight.len(), t.load()), (0, 0));
    }

    /// One file with two pieces that are the same, which someone looks for here.
    fn begun(dir: &Path, store: &FsStore) -> Result<Transfer> {
        let mut rec = Record::new(TransferId([1; 16]), PeerId([1; 32]), Deal::give());
        rec.deal = Deal::take(rec.deal.mine).unwrap();
        (rec.dest, rec.listed) = (Some(dir.into()), true);
        let mut t = Transfer::new(rec, &Drives::default());
        let mut list = List::new(store.list(&t.rec.id))?;
        list.push(list::Entry {
            path: "a".into(),
            size: 8,
            mtime: None,
            mode: None,
        })?;
        list.save()?;
        (t.rec.files, t.rec.bytes) = (list.files(), list.bytes());
        (t.list, t.folder) = (Some(list), Folder::There);
        t.rec.deal.say(Says::Takes);
        knows(&mut t)?;
        Ok(t)
    }

    fn knows(t: &mut Transfer) -> Result<()> {
        let of = Region {
            files: 0..1,
            bytes: 0..8,
        };
        let hash = manifest::chunk_hash(b"some");
        let new = t.knows(&of, vec![(4, hash), (4, hash)], &Ranges::default())?;
        t.not_here(&new);
        Ok(())
    }

    /// Someone was making some of it safe when FileShare ended. The disk may have said to them that
    /// it's lost, and doesn't say so again: only what they said is safe is saved as that.
    #[test]
    fn nothing_is_safe_at_the_end_that_someone_else_asked_for() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = FsStore::open(dir.path().join("state"))?;
        let mut t = begun(dir.path(), &store)?;
        for w in t.places(0, 4) {
            w.to.write(b"some", w.piece.at, w.piece.turn)?;
            t.wrote([(w, Some(Ok(())))], u64::MAX, false);
        }
        assert!(t.get.here.has(0));
        let theirs = t.starts_keeping(true, 0);
        assert!(theirs.is_some());
        t.close(&store);
        assert_eq!(store.load_got(&t.rec.id)?.safe, Ranges::default());
        Ok(())
    }

    /// Someone deleted what was here of a file. It's noted that it isn't safe any more before any of it
    /// comes again: or after a crash it would be taken for being there, as the file is.
    #[test]
    fn what_was_deleted_is_not_safe_after_a_crash() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = FsStore::open(dir.path().join("state"))?;
        let mut t = begun(dir.path(), &store)?;
        t.get.got.safe.insert(0..4);
        t.get.here.insert(0..4);
        t.get.changed = true;
        t.save(&store)?;
        assert_eq!(store.load_got(&t.rec.id)?.safe.count(), 4);
        let look = t.looks().unwrap();
        let found = Found::at(&Drives::default(), &look.staging, &look.moving);
        t.looked((found, look.begun), Ok(()), None, &store);
        assert!(t.folder == Folder::There && t.get.here.is_empty());
        assert_eq!(store.load_got(&t.rec.id)?.safe.count(), 0);
        Ok(())
    }

    /// Some of it is asked about again while a piece of it is still being written. That one counts for
    /// nothing any more, also if the same comes again, and what comes is written after it.
    #[test]
    fn what_comes_again_is_not_what_is_still_written() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = FsStore::open(dir.path().join("state"))?;
        let mut t = begun(dir.path(), &store)?;
        let older = t.places(0, 4).remove(0);
        let list = List::open(store.list(&t.rec.id), Some(1))?;
        t.get.is_wrong(&older.piece, &list)?;
        knows(&mut t)?;
        let newer = t.places(0, 4).remove(0);
        assert!(newer.piece.turn > older.piece.turn);
        t.wrote([(older, Some(Ok(())))], u64::MAX, false);
        assert!(!t.get.here.has(0));
        t.wrote([(newer, Some(Ok(())))], u64::MAX, false);
        assert!(t.get.here.has(0));
        Ok(())
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::{
        crash::{self, disk, files, how, kept, on_disk, Its, Name, OTHER, TORN},
        small,
        staged::Staged,
        whole::anything,
        Inner,
    };
    use std::mem::{ManuallyDrop, MaybeUninit};

    /// One that nothing is asked of but whether it still writes.
    fn node() -> ManuallyDrop<Node> {
        let mut inner = Arc::<MaybeUninit<Inner>>::new_uninit();
        let at = Arc::get_mut(&mut inner)
            .unwrap()
            .as_mut_ptr()
            .cast::<Inner>();
        ManuallyDrop::new(Node {
            inner: unsafe {
                std::ptr::addr_of_mut!((*at).writing).write(RwLock::new(()));
                std::mem::transmute(inner)
            },
        })
    }

    fn is_shut_down(_: &Node) -> bool {
        kani::any()
    }

    const DATA: [u8; 6] = [0, 1, 2, 3, 4, 5];
    /// What was written: which bytes, and to where in the file.
    static mut WROTE: ([Option<(u8, usize, u64)>; 4], usize) = ([None; 4], 0);
    static mut RIGHT: bool = false;

    fn writes(_: &Staged, data: &[u8], at: u64, _: u64) -> io::Result<()> {
        unsafe {
            assert!(RIGHT, "nothing is written that isn't what it should be");
            WROTE.0[WROTE.1] = Some((data[0], data.len(), at));
            WROTE.1 += 1;
        }
        match kani::any() {
            true => Ok(()),
            false => Err(ErrorKind::Other.into()),
        }
    }

    fn hash(_: &[u8]) -> manifest::Hash {
        unsafe { [u8::from(RIGHT); 32] }
    }

    fn piece() -> get::Write {
        let piece: Piece = Piece {
            hash: [1; 32],
            ..anything()
        };
        kani::assume(piece.start <= piece.at);
        get::Write {
            piece,
            to: small::Arc::default(),
            copied: kani::any(),
        }
    }

    /// If it's what was asked for, all files that want it get it, each where it belongs in that one.
    /// Otherwise none does.
    #[kani::proof]
    #[kani::unwind(33)]
    #[kani::stub(Staged::write, writes)]
    #[kani::stub(Node::is_shut_down, is_shut_down)]
    #[kani::stub(crate::manifest::chunk_hash, hash)]
    fn it_goes_to_all_who_want_it() {
        unsafe { RIGHT = kani::any() };
        let to = [piece(), piece()];
        let at = to
            .each_ref()
            .map(|w| (w.piece.file, w.piece.at, w.piece.at - w.piece.start));
        let done = node().write(to.into(), &DATA);
        for (n, (file, its, at)) in at.into_iter().enumerate() {
            let wrote = unsafe { WROTE.0[n] };
            assert!(wrote.is_none_or(|wrote| wrote == (DATA[0], DATA.len(), at)));
            let Some((w, how)) = done.get(n) else {
                assert!(wrote.is_none());
                continue;
            };
            assert!((w.piece.file, w.piece.at) == (file, its) && how.is_some() == wrote.is_some());
            kani::cover!(matches!(how, Some(Ok(()))), "it's written");
            kani::cover!(matches!(how, Some(Err(_))), "it can't be");
            kani::cover!(how.is_none(), "it's something else");
        }
        std::mem::forget(done);
    }

    fn now<T: Work>(it: &Node, with: T, what: impl FnOnce(&Node, T) + Send + 'static) {
        what(it, with);
    }

    fn later<T: Work>(_: &Node, with: T, what: impl FnOnce(&Node, T) + Send + 'static) {
        std::mem::forget((with, what));
    }

    fn one_of_them(_: &Node, to: Vec<get::Write>, data: &[u8]) -> Vec<Wrote> {
        unsafe {
            let first = data.first().copied().unwrap_or_default();
            WROTE.0[WROTE.1] = Some((first, data.len(), to[0].piece.at));
            WROTE.1 += 1;
        }
        std::mem::forget(to);
        Vec::new()
    }

    kept! {
        /// Of pieces that came together each one is what's between the one before it and the next.
        #[kani::unwind(5)]
        #[kani::stub(Node::apart, now)]
        #[kani::stub(Node::then, later)]
        #[kani::stub(Node::write, one_of_them)]
        fn each_gets_its_own_bytes() {
            let len: [u32; 3] = kani::any();
            kani::assume(len.iter().all(|len| 0 < *len && *len < 5));
            kani::assume(len[0] + len[1] + len[2] == 6);
            let to = [piece(), piece(), piece()];
            let at = to.each_ref().map(|w| w.piece.at);
            let mut to = to.into_iter();
            let expected = [0, 1, 2].map(|n| (at[n], len[n], vec![to.next().unwrap()]));
            let came = Came {
                from: None,
                expected: expected.into(),
                data: DATA.into(),
            };
            node().write_out(TransferId([0; 16]), came);
            let mut from = 0;
            for n in 0..3 {
                assert!(unsafe { WROTE.0[n] } == Some((from, len[n] as usize, at[n])));
                from += len[n] as u8;
            }
            kani::cover!(from == 6);
        }
    }

    fn may_fit(_: &Full, _: u64, _: u64, _: u64) -> bool {
        kani::any()
    }

    /// Two came together, asked for or not, or one twice. Either all of that stays, or only what was
    /// asked for, once each. Whatever stays has its own bytes.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(Full::takes, may_fit)]
    fn what_there_is_room_for_keeps_its_bytes() {
        let mut t = ManuallyDrop::new(anything::<Transfer>());
        unsafe {
            std::ptr::write(&mut t.inflight, Default::default());
            std::ptr::write(&mut t.line, Default::default());
        }
        let what: [At; 2] = [(kani::any(), 2), (kani::any(), 1)];
        for (at, _) in what {
            if kani::any() {
                let len = kani::any::<u32>().into();
                let of = InFlight { len, ..anything() };
                t.inflight.insert(at, of);
            }
        }
        let (first, all) = (2, 3);
        let data = &DATA[..all];
        let (now, some) = t.only_asked(what.into(), data.into(), &Full::default());
        let asked = |(at, len): &At| {
            t.inflight
                .get(at)
                .is_some_and(|of| u64::from(*len) <= of.len)
        };
        match now[..] {
            [] => assert!(some.is_empty()),
            [one] => {
                // Each byte says where it was.
                let from = some[0] as usize;
                assert!(some.len() == one.1 as usize && asked(&one));
                assert!((from, one) == (0, what[0]) || (from, one) == (first, what[1]));
                assert!(some[some.len() - 1] as usize == from + some.len() - 1);
            }
            _ => {
                assert!(now[0] == what[0] && now[1] == what[1] && some.len() == all);
                assert!((some[0], some[1], some[2]) == (0, 1, 2));
            }
        }
        kani::cover!(
            now.len() == 1 && now[0].0 != what[0].0,
            "only the last was asked for"
        );
        kani::cover!(now.len() == 1 && what[0].0 == what[1].0, "it came twice");
        kani::cover!(now.is_empty(), "nothing was asked for");
        std::mem::forget((now, some));
    }

    const ROOT: usize = 0;
    const HERE: usize = 1;
    const DEST: usize = 2;
    const FROM: usize = 3;
    const TO: usize = 4;
    const NEW: u8 = 9;

    fn nothing(_: &Path, _: Option<u32>, _: Option<i64>) {}

    fn one_by_one<T: Sync, R: Send>(_: usize, all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
        all.iter().map(it).collect()
    }

    fn all_of_them<T: Sync, R: Send>(all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
        all.iter().map(it).collect()
    }

    fn drop_spot(_: &mut Spot) {}

    /// There's only this one.
    fn its_place(_: &Spot) -> &Path {
        Path::new("/bb/to")
    }

    /// Whose fault it is makes no difference here.
    fn whoever(e: io::Error, _: &Path, _: &Path) -> io::Error {
        e
    }

    /// Two folders, a file that's to be moved from one to the other, and what may be there.
    fn any() {
        let d = disk();
        how().called = &[
            ("/", 9),
            ("/a", ROOT),
            ("/bb", ROOT),
            ("/a/0", HERE),
            ("/bb/to", DEST),
        ];
        for n in 0..5 {
            let ours = n != TO;
            let there = (ours || kani::any()).then_some(n);
            let kept = there.filter(|_| n != DEST || kani::any());
            d.names[n] = Name { now: there, kept };
            files()[n] = Its {
                has: if ours { NEW } else { OTHER },
                synced: true,
                len: 0,
                tells: false,
                ours,
            };
        }
        how().theirs = kani::any::<bool>().then_some(TO);
        how().across = kani::any();
    }

    on_disk! {
        /// Whatever may be there or come in between: a file that's said to have its place is there
        /// for good, any other is still where it was, or nobody wants it any more. Nothing else is
        /// replaced or deleted.
        #[kani::unwind(6)]
        #[kani::stub(Node::is_shut_down, is_shut_down)]
        #[kani::stub(if_its_folder, whoever)]
        #[kani::stub(fsio::apply_metadata, nothing)]
        #[kani::stub(Spot::fill, crash::fills)]
        #[kani::stub(Spot::path, its_place)]
        #[kani::stub(fsio::in_threads, one_by_one)]
        #[kani::stub(fsio::as_it_waits, all_of_them)]
        #[kani::stub(<Spot as std::ops::Drop>::drop, drop_spot)]
        fn it_gets_its_place_or_stays() {
            any();
            let d = disk();
            let moves = vec![Move {
                of: crate::engine::list::known::its(0, 0..1),
                from: "/a/0".into(),
                to: Spot::known("/bb/to"),
            }];
            let staging: &staged::Staging = Box::leak(Box::default());
            how().ends = Some(&staging.over);
            let moved = node().move_all(moves, staging);
            let over = staging.over.load(Ordering::SeqCst);
            let its = Some(NEW);
            match &moved[0].1 {
                Ok(true) => {
                    assert!(d.has(TO) == its && d.after(TO) == its);
                    kani::cover!(!d.stopped, "it's there");
                }
                how => {
                    // If it's not where it was, that shows when it's to be moved again.
                    assert!(d.has(FROM) == its || d.has(TO) == its || over);
                    kani::cover!(how.is_err() && !d.stopped, "it can't be moved");
                    kani::cover!(how.is_ok() && d.has(TO) == Some(OTHER), "it's taken");
                    kani::cover!(over && d.has(FROM).is_none(), "nobody wants it");
                }
            }
            assert!(d.after(FROM) == its || d.after(TO) == its || over);
            assert!([None, its, Some(OTHER)].contains(&d.after(TO)));
            assert!(!d.harmed && moved.len() == 1);
            std::mem::forget(moved);
        }
    }
}

/// Whatever is noted as asked for is on its way on a session that's open: for one page of the list, and
/// two sessions at once. As it's any page, that's so for all of them.
#[cfg(kani)]
mod pages {
    use super::*;
    use crate::engine::{
        crash::kept,
        line, list,
        whole::{anything, elapsed, now},
    };
    use std::{mem::ManuallyDrop, ptr::write};

    /// The page that nothing is said of, and on which sessions an answer to that is still to come.
    static mut PAGE: u64 = 0;
    static mut COMES: [bool; 2] = [false; 2];
    /// Those that are open.
    static mut OPEN: [bool; 2] = [false; 2];
    /// How many pages are here.
    static mut HERE: u64 = 0;
    /// How many were asked for just now, and how often this one was.
    static mut SAID: (u64, u32) = (0, 0);

    fn pages(_: &List) -> u64 {
        unsafe { HERE }
    }

    /// What's proven of it: there's one more, or it's as before.
    fn add(_: &mut List, _: &[u8]) -> Result<()> {
        match kani::any() {
            0u8 => {
                unsafe { HERE += 1 };
                Ok(())
            }
            1 => Err(ErrorKind::Other.into()).map_err(Error::Io),
            _ => Err(Error::Closed),
        }
    }

    fn how_many(_: &List) -> u64 {
        kani::any()
    }

    fn send(_: &Ctl, m: Msg) {
        let Msg::GetList { page, .. } = &m else {
            unreachable!()
        };
        unsafe {
            SAID.0 += 1;
            SAID.1 += u32::from(*page == PAGE);
        }
        std::mem::forget(m);
    }

    fn text(_: std::fmt::Arguments<'_>) -> String {
        String::from(".")
    }

    fn session(id: usize) -> ManuallyDrop<Sess> {
        let mut s = ManuallyDrop::new(anything::<Sess>());
        let hello = AtomicBool::new(true);
        let feats = Feats {
            hello,
            ..anything()
        };
        unsafe {
            write(&mut s.id, id as u64);
            write(&mut s.feats, Arc::new(feats));
        }
        s
    }

    fn is_missing(t: &Transfer) -> bool {
        unsafe { HERE < t.pages }
    }

    /// What's so at any time.
    fn is_valid(t: &Transfer) -> bool {
        let Some((on, _)) = t.page_from else {
            return true;
        };
        let on = on as usize;
        let (page, here) = unsafe { (PAGE, HERE) };
        let asked = here <= page && page < t.pages_asked;
        // There may be more by now: they came from who was asked before.
        let few = t.pages_asked <= here.max(t.pages.min(here + PAGES));
        let its = !t.sends() && t.is_open();
        its && on < 2 && unsafe { OPEN[on] && (!asked || COMES[on]) } && few
    }

    /// Any that's received, or not.
    fn any() -> ManuallyDrop<Transfer> {
        let some = |n: &u64| *n < 1 << 60;
        unsafe {
            (PAGE, COMES, OPEN) = kani::any();
            HERE = kani::any_where(some);
            kani::assume((!COMES[0] || OPEN[0]) && (!COMES[1] || OPEN[1]));
        }
        let mut t = ManuallyDrop::new(anything::<Transfer>());
        unsafe {
            write(&mut t.rec.deal, kani::any());
            write(&mut t.rec.why, None);
            write(&mut t.folder, Folder::There);
            write(&mut t.list, Some(list::known::any()));
            write(&mut t.pages, kani::any_where(some));
            write(&mut t.pages_asked, kani::any());
            write(&mut t.regions, HashMap::new());
            write(&mut t.inflight, line::known::asked(None));
            write(&mut t.looked, kani::any_where(|n| *n < 1 << 30));
            write(
                &mut t.page_from,
                kani::any::<bool>().then(|| (kani::any(), now())),
            );
        }
        // It isn't changed that often.
        kani::assume(is_valid(&t) && t.rec.deal.mine.n < 1 << 60);
        t
    }

    /// What was said is on its way on this session.
    fn is_asked(on: usize) {
        unsafe {
            assert!(SAID.1 <= 1, "it's asked for twice at once");
            COMES[on] |= SAID.1 > 0;
        }
    }

    kept! {
        /// The loop comes by. If a page is missing, that's on its way on a session that's open, unless
        /// there's none. And if they don't come, all are asked for on another one, if there is one.
        #[kani::unwind(10)]
        #[kani::stub(List::pages, pages)]
        #[kani::stub(Ctl::send, send)]
        #[kani::stub(Instant::now, now)]
        #[kani::stub(Instant::elapsed, elapsed)]
        fn the_next_page_is_asked_for() {
            let mut t = any();
            let all = [session(0), session(1)];
            let open = unsafe { OPEN };
            let all: ManuallyDrop<[Sess; 2]> = unsafe { std::mem::transmute(all) };
            let from = usize::from(!open[0]);
            let all = &all[from..(1 + usize::from(open[1])).max(from)];
            let was = t.page_from.map(|(on, _)| on);
            if let Some(s) = t.asks_pages_on(all) {
                t.next_pages(s.id, &s.ctl);
                is_asked(s.id as usize);
            }
            let said = unsafe { SAID.0 };
            assert!(is_valid(&t));
            let now = t.page_from.map(|(on, _)| on);
            let can = !t.sends() && t.is_open() && is_missing(&t) && !all.is_empty();
            let first = unsafe { PAGE == HERE };
            if can {
                let on = now.unwrap() as usize;
                assert!(!first || unsafe { COMES[on] }, "nobody asks for the next page");
            } else {
                assert!(said == 0);
            }
            kani::cover!(can && was.is_none() && said > 1, "they're asked for");
            kani::cover!(can && was == now && said == 0, "they're on their way");
            kani::cover!(can && was == now && said == 1, "one has to come once more");
            kani::cover!(can && was.is_some() && was != now, "they're asked for elsewhere");
        }
    }

    kept! {
        /// A page comes, whichever it is and on whichever session. If it's the next one there's one less
        /// that's missing, unless the disk fails or it's of no use at all. In any case those that are
        /// noted are on their way.
        #[kani::unwind(10)]
        #[kani::stub(List::pages, pages)]
        #[kani::stub(List::add, add)]
        #[kani::stub(List::files, how_many)]
        #[kani::stub(List::bytes, how_many)]
        #[kani::stub(Ctl::send, send)]
        #[kani::stub(Instant::now, now)]
        #[kani::stub(std::fmt::format, text)]
        fn a_page_comes() {
            let mut t = any();
            let on = kani::any_where(|on| *on < 2 && unsafe { OPEN[*on] });
            let page = kani::any();
            let ctl = ManuallyDrop::new(anything::<Ctl>());
            let was = unsafe { HERE };
            let asked = t.page_from.is_some() && is_missing(&t);
            // That may be the last time.
            unsafe { COMES[on] &= page != PAGE };
            let all = t.hears_page((on as u64, &ctl), page, &[]);
            is_asked(on);
            // If that ended it, nothing is noted any more: whoever changes it sees to that.
            assert!(is_valid(&t) || !t.is_open());
            let here = unsafe { HERE };
            assert!(here == was || here == was + 1 && page == was);
            let failed = t.folder == Folder::New && t.page_from.is_none();
            assert!(!asked || page != was || here > was || failed || !t.is_open());
            assert!(all.is_none_or(|all| all != is_missing(&t)));
            kani::cover!(all == Some(false) && unsafe { SAID.0 } == 1, "the next one is asked for");
            kani::cover!(all == Some(false) && unsafe { SAID.0 } == 0, "it was asked for elsewhere");
            kani::cover!(all == Some(true), "that's all of them");
            kani::cover!(asked && page > was, "it's too early");
            kani::cover!(asked && page < was, "it's here already");
            kani::cover!(asked && page == was && t.page_from.is_none() && t.is_open(), "the disk fails");
            kani::cover!(asked && !t.is_open(), "it's of no use");
        }
    }

    kept! {
        /// A session ends, or it's paused, or nobody knows what's here: nothing is noted that was to come
        /// on that one.
        #[kani::unwind(4)]
        #[kani::stub(List::pages, pages)]
        fn no_page_is_waited_for_on_a_session_that_ended() {
            let mut t = any();
            let (gone, all): (usize, bool) = (kani::any_where(|on| *on < 2), kani::any());
            t.nothing_comes(|on| all || on == gone as u64);
            unsafe { (OPEN[gone], COMES[gone]) = (false, false) };
            assert!(is_valid(&t) && (!all || t.page_from.is_none()));
            kani::cover!(t.page_from.is_some(), "it's on its way on the other one");
            kani::cover!(is_missing(&t) && t.page_from.is_none(), "it's asked for again");
        }
    }
}

/// The same for pieces, and for what files are made of: for one piece and one region that nothing else is
/// said of, with two sessions and another one of each at once.
#[cfg(kani)]
mod requests {
    use super::*;
    use crate::engine::{
        crash::kept,
        get::known::maybe,
        line, list,
        pieces::{self, Pieces},
        shares,
        whole::{anything, elapsed, now},
    };
    use std::{
        alloc::Allocator, cmp::PartialEq as Same, mem::ManuallyDrop, ops::Range, ptr::write,
    };

    /// Who sends it, and one of the others.
    const WHO: [PeerId; 2] = [PeerId([1; 32]), PeerId([2; 32])];

    /// In place of [`paths`]'s, which are proven there: any of the paths that there are, or none.
    fn pick(lanes: &[Lane], _: u64, _: u64, _: bool) -> Option<usize> {
        kani::any_where(|on: &Option<usize>| on.is_none_or(|on| on < lanes.len()))
    }

    fn rescuer(lanes: &[Lane], from: usize, _: u64, _: (Duration, bool)) -> Option<usize> {
        kani::any_where(|on: &Option<usize>| on.is_none_or(|on| on < lanes.len() && on != from))
    }

    /// In place of [`Vec`]'s: it takes up room for four the first time, and more isn't needed here.
    fn push<T, A: Allocator>(all: &mut Vec<T, A>, one: T) {
        let n = all.len();
        unsafe {
            if all.capacity() == 0 {
                let new = Vec::with_capacity_in(4, std::ptr::read(all.allocator()));
                write(all, new);
            }
            assert!(n < 4 && all.capacity() >= 4);
            write(all.as_mut_ptr().add(n), one);
            all.set_len(n + 1);
        }
    }

    fn push_all<T: Clone, A: Allocator>(all: &mut Vec<T, A>, some: &[T]) {
        match some {
            [] => {}
            [one] => push(all, one.clone()),
            _ => panic!("that's more than a byte"),
        }
    }

    fn reserve<T, A: Allocator>(all: &mut Vec<T, A>, more: usize) {
        assert!(all.capacity() - all.len() >= more);
    }

    /// In any order.
    fn sort<T, F: FnMut(&T, &T) -> bool>(all: &mut [T], _: &mut F) {
        if all.len() == 2 && kani::any() {
            all.swap(0, 1);
        }
    }

    /// Only when it should be there depends on that.
    fn finish(_: &Lane, _: u64) -> Option<f64> {
        None
    }

    fn time(_: f64) -> Duration {
        Duration::new(kani::any_where(|s| *s <= 600), 0)
    }

    /// Up to two that wait. That these are two, and none if nothing is left, is proven of the real one.
    fn next_pieces(
        _: &mut Transfer,
        _: &PeerId,
        _: (usize, u64),
        _: Instant,
    ) -> (get::Few<At>, bool) {
        let mut some = get::Few::default();
        let (a, b): (At, At) = kani::any();
        kani::assume(a.0 != b.0);
        if kani::any() {
            some.push(a);
            if kani::any() {
                some.push(b);
            }
        }
        let none = some.is_empty() && kani::any();
        (some, none)
    }

    kept! {
        /// What's asked for next waits, and nothing is in it twice. None are left only if none wait.
        #[kani::unwind(4)]
        fn what_waits_is_next() {
            let mut t = any([None; 2]);
            let piece = || Piece { len: kani::any_where(|n| *n > 0), ..anything() };
            let both = [(piece(), kani::any()), (piece(), kani::any())];
            t.get.pieces = pieces::known::both(both);
            let most = (kani::any(), kani::any());
            let (some, none) = t.next_pieces(&WHO[0], most, now());
            let [a, b, c] = some.each();
            assert!(c.is_none() && (a.is_none() || a.map(|a| a.0) != b.map(|b| b.0)));
            for one in [a, b].into_iter().flatten() {
                assert!(t.get.pieces.place(one.0) == Some(Where::Todo));
            }
            assert!(!none || some.is_empty());
            let waits = both[0].1 == Where::Todo || both[1].1 == Where::Todo;
            assert!(none != waits);
            kani::cover!(some.len() == 2, "both wait");
            kani::cover!(waits && some.is_empty(), "no more is to come now");
            kani::cover!(none, "none are left");
        }
    }

    fn nothing(_: &mut Transfer, _: &mut [Lane], _: &mut Asks) -> Result<()> {
        Ok(())
    }

    /// Some of those that someone else was asked for.
    fn late(t: &Transfer, lanes: &[Lane], _: &PeerId, _: Instant) -> Vec<At> {
        let mut some = Vec::new();
        for one in t.inflight.each() {
            if let Some((at, c)) = one {
                if kani::any() && lanes[0].sess != c.sess && lanes[1].sess != c.sess {
                    some.push((*at, c.len as u32));
                }
            }
        }
        some
    }

    fn soon(_: &Lane, _: u64) -> Option<f64> {
        maybe(|| 1.0)
    }

    kept! {
        /// What others are late with was asked of someone else than who it's about to be asked of, and
        /// nothing is in it twice.
        #[kani::unwind(4)]
        #[kani::stub(std::vec::Vec::push, push)]
        #[kani::stub(std::vec::Vec::reserve, reserve)]
        #[kani::stub(core::slice::sort::unstable::sort, sort)]
        #[kani::stub(Lane::finish, soon)]
        #[kani::stub(Ranges::has_all, crate::engine::ranges::known::has_all)]
        #[kani::stub(<PeerId as Same>::eq, shares::proofs::is_who)]
        fn what_others_are_late_with_is_theirs() {
            crate::engine::whole::any_one();
            let mut t = any(kani::any());
            t.swarm = maybe(|| shares::proofs::with_others([WHO[1], PeerId([3; 32])]));
            let (lanes, at) = (two_lanes(), kani::any());
            unsafe { AT = at };
            let was = sess_of(&t, at);
            let all = t.late(&lanes, &WHO[usize::from(kani::any::<bool>())], now());
            let n = count(&all);
            let theirs = was.is_some_and(|on| lanes[0].sess != on && lanes[1].sess != on);
            assert!(n == 0 || n == 1 && theirs);
            kani::cover!(all.len() == 2 && n == 1, "both are");
            kani::cover!(n == 0 && theirs, "it's about to come");
            std::mem::forget(all);
        }
    }

    fn lane(sess: u64) -> Lane {
        let few = || kani::any_where(|n| *n < 1 << 50);
        Lane {
            sess,
            rate: None,
            chunks: few() as _,
            queued: few(),
            benched: kani::any(),
            silent: false,
            was_idle: false,
            recent: 0.0,
            careful: false,
        }
    }

    /// One that's being received, with up to two pieces and two regions that were asked for.
    fn any(on_the_way: [Option<u64>; 2]) -> ManuallyDrop<Transfer> {
        let mut t = ManuallyDrop::new(anything::<Transfer>());
        let some = [region(), region()];
        kani::assume(some[0] != some[1]);
        let asked = |r| kani::any::<bool>().then(|| (r, question()));
        let [a, b] = some;
        unsafe {
            write(&mut t.rec.id, TransferId([0; 16]));
            write(&mut t.rec.peer, WHO[0]);
            write(&mut t.rec.deal, kani::any());
            write(&mut t.rec.why, None);
            write(&mut t.folder, Folder::There);
            write(&mut t.list, Some(list::known::any()));
            write(&mut t.regions, HashMap::of([asked(a), asked(b), None]));
            write(&mut t.inflight, line::known::two(on_the_way));
            write(&mut t.line, line::known::line(None));
            write(&mut t.page_from, None);
            write(&mut t.swarm, None);
            write(&mut t.get, get::known::any(None));
            write(&mut t.looked, kani::any_where(|n| *n < 1 << 30));
        }
        // No list has more bytes, see [`List::add`].
        kani::assume(on_the_way.iter().flatten().all(|at| *at < 1 << 60));
        kani::assume(t.takes() && t.is_moving());
        t
    }

    fn region() -> Region {
        let ends = |r: &Range<u64>| r.start < r.end && r.end < 1 << 50;
        Region {
            files: kani::any_where(ends),
            bytes: kani::any_where(ends),
        }
    }

    fn question() -> Question {
        Question {
            sess: kani::any(),
            at: now(),
            waited: elapsed(&now()),
        }
    }

    fn sess_of(t: &Transfer, at: u64) -> Option<u64> {
        t.inflight.get(&at).map(|c| c.sess)
    }

    fn sess_about(t: &Transfer, of: &Region) -> Option<u64> {
        t.regions.get(of).map(|q| q.sess)
    }

    /// The piece that nothing else is said of, and how often it's asked for over each of the two paths.
    static mut AT: u64 = 0;
    static mut SAID: [u32; 2] = [0; 2];

    fn count(all: &[At]) -> u32 {
        let mut n = 0;
        for (at, _) in all {
            n += u32::from(*at == unsafe { AT });
        }
        n
    }

    /// In place of [`Transfer::said`]: that this is what's asked for is proven of it below.
    fn say(_: &Transfer, _: &PeerId, asks: &[Vec<At>], _: &mut Asks) {
        unsafe { SAID = [count(&asks[0]), count(&asks[1])] };
    }

    /// If it was asked for, it was once, and that's where it's noted. If not, nothing is noted anew.
    fn is_noted((was, now): (Option<u64>, Option<u64>), said: [u32; 2], lanes: &[Lane; 2]) {
        match said {
            [0, 0] => assert!(now == was, "it's noted, but nobody was asked"),
            [1, 0] => assert!(now == Some(lanes[0].sess), "it's noted elsewhere"),
            [0, 1] => assert!(now == Some(lanes[1].sess), "it's noted elsewhere"),
            _ => panic!("it's asked for more than once"),
        }
    }

    fn two_lanes() -> [Lane; 2] {
        let lanes = [lane(kani::any()), lane(kani::any())];
        kani::assume(lanes[0].sess != lanes[1].sess);
        lanes
    }

    kept! {
        /// What was collected for each path is said there, all of it, once: to the sender under the one
        /// name, to the others under the one that all know.
        #[kani::unwind(4)]
        #[kani::stub(<PeerId as Same>::eq, shares::proofs::is_who)]
        fn what_is_collected_is_said() {
            let mut t = any([None; 2]);
            let to = usize::from(kani::any::<bool>());
            t.rec.id = TransferId([1; 16]);
            t.swarm = maybe(|| shares::proofs::with_others([WHO[1], PeerId([3; 32])]));
            let [a, b, c]: [At; 3] = kani::any();
            let asks = [vec![a, b], vec![c]];
            unsafe { AT = kani::any() };
            let all = [count(&asks[0]), count(&asks[1])];
            let mut out = Asks::default();
            t.said(&WHO[to], &asks, &mut out);
            let mut said = [0; 2];
            for (on, m) in &out.said {
                let Msg::Get { id, what } = m else {
                    unreachable!()
                };
                let common = to == 1 && t.swarm.is_some();
                assert!(id.0[0] == u8::from(!common));
                said[*on] += count(what);
            }
            assert!(said[0] == all[0] && said[1] == all[1]);
            kani::cover!(said[0] > 0 && said[1] > 0, "over both");
            kani::cover!(said[0] + said[1] == 0, "only others");
            std::mem::forget((asks, out));
        }
    }

    kept! {
        /// What doesn't come soon is asked for over another path: it's noted there from then on, and
        /// it's asked for there once.
        #[kani::unwind(4)]
        #[kani::stub(core::slice::sort::unstable::sort, sort)]
        #[kani::stub(std::vec::Vec::push, push)]
        #[kani::stub(std::vec::Vec::reserve, reserve)]
        #[kani::stub(paths::rescuer, rescuer)]
        #[kani::stub(Lane::finish, finish)]
        #[kani::stub(Duration::from_secs_f64, time)]
        fn what_is_late_is_asked_for_elsewhere() {
            let mut t = any(kani::any());
            let mut lanes = two_lanes();
            let at = kani::any();
            unsafe { AT = at };
            let was = sess_of(&t, at);
            let mut asks = [Vec::new(), Vec::new()];
            t.rescue(now(), (WHO[0], &mut lanes), &mut asks);
            let said = [count(&asks[0]), count(&asks[1])];
            let new = said[0] + said[1] > 0;
            let now = sess_of(&t, at);
            is_noted((was, now), said, &lanes);
            assert!(!new || was.is_some() && was != now);
            kani::cover!(asks[0].len() + asks[1].len() == 2 && new, "two at once");
            kani::cover!(!new && was.is_some(), "it's left where it is");
            std::mem::forget(asks);
        }
    }

    /// In place of [`Transfer::rescue`], as proven above.
    fn rescue(
        t: &mut Transfer,
        now: Instant,
        (who, lanes): (PeerId, &mut [Lane]),
        asks: &mut [Vec<At>],
    ) {
        let one = t.inflight.iter().next().map(|(at, c)| (*at, c.sess, c.len));
        let Some((at, sess, len)) = one.filter(|_| kani::any()) else {
            return;
        };
        let to = usize::from(lanes[0].sess == sess);
        if lanes[1 - to].sess == sess {
            t.ask(now, (who, &mut lanes[to]), at, len);
            asks[to].push((at, len as u32));
        }
    }

    fn asks(others: bool) {
        let mut t = any([kani::any(), None]);
        let whose = usize::from(others && kani::any());
        if others {
            t.swarm = Some(shares::proofs::with_others([WHO[1], PeerId([3; 32])]));
        }
        let mut lanes = two_lanes();
        let mut cfg = ManuallyDrop::new(anything::<NodeConfig>());
        cfg.max_inflight = kani::any_where(|n| *n < 1 << 20);
        let at = kani::any();
        unsafe { AT = at };
        let was = sess_of(&t, at);
        let room = kani::any_where(|n| *n < 1 << 60);
        let done = t.asks(&cfg, WHO[whose], &mut lanes, kani::any(), room);
        std::mem::forget(done.unwrap_or_else(|_| unreachable!()));
        let (said, now) = (unsafe { SAID }, sess_of(&t, at));
        is_noted((was, now), said, &lanes);
        let new = said[0] + said[1] > 0;
        kani::cover!(new && was.is_none(), "it's asked for");
        kani::cover!(
            new && was.is_some() && was != now,
            "it's asked for elsewhere"
        );
        kani::cover!(!new && now.is_some(), "it's on its way");
    }

    /// Of what's asked for only that's looked at, and not how fast anything is.
    macro_rules! asked {
        ($(#[$about:meta])* fn $name:ident() $what:block) => {
            kept! {
                $(#[$about])*
                #[kani::unwind(4)]
                #[kani::stub(std::vec::Vec::push, push)]
                #[kani::stub(std::vec::Vec::reserve, reserve)]
                #[kani::stub(Transfer::learns, nothing)]
                #[kani::stub(Transfer::next_pieces, next_pieces)]
                #[kani::stub(Transfer::late, late)]
                #[kani::stub(Transfer::rescue, rescue)]
                #[kani::stub(Transfer::said, say)]
                #[kani::stub(paths::pick, pick)]
                #[kani::stub(Lane::finish, finish)]
                #[kani::stub(Pieces::put, pieces::known::put)]
                #[kani::stub(Pieces::waiting, pieces::known::waiting)]
                #[kani::stub(Pieces::len, pieces::known::len)]
                #[kani::stub(get::Get::wanted, get::known::wanted)]
                #[kani::stub(get::Get::bytes, get::known::count)]
                #[kani::stub(Duration::from_secs_f64, time)]
                #[kani::stub(<PeerId as Same>::eq, shares::proofs::is_who)]
                #[kani::stub(Instant::now, now)]
                fn $name() $what
            }
        };
    }

    asked! {
        /// Whatever is noted was asked for on that session, once, and whatever was asked for is noted.
        fn what_is_asked_for_is_noted() { asks(false) }
    }

    asked! {
        /// The same with one of the others who are sent it too, or if there are any.
        fn what_is_asked_of_others_is_noted() { asks(true) }
    }

    /// In place of the real one: whichever is next, if any.
    fn next_region(_: &mut get::Get, _: &List) -> Result<Option<Region>> {
        fails()?;
        Ok(maybe(region))
    }

    fn none_are_next(_: &mut get::Get, _: &List) -> Result<Option<Region>> {
        Ok(None)
    }

    /// No list has more, see [`List::add`].
    fn bytes<H: Ord + Copy>(_: &Pieces<H>) -> u64 {
        kani::any_where(|n| *n < 1 << 60)
    }

    fn how_many<H: Ord + Copy>(_: &Pieces<H>) -> usize {
        kani::any_where(|n| *n < 1 << 60)
    }

    fn nothing_said() -> Asks {
        Asks {
            said: Vec::with_capacity(4),
            bytes: 0,
            late: Vec::with_capacity(4),
        }
    }

    /// How often this was asked, and on which session.
    fn is_asked(said: &[(usize, Msg)], of: &Region, lanes: &[Lane; 2]) -> (u32, Option<u64>) {
        let mut asked = (0, None);
        for (on, m) in said {
            let Msg::GetCuts { of: its, .. } = m else {
                unreachable!()
            };
            if its == of {
                asked = (asked.0 + 1, Some(lanes[*on].sess));
            }
        }
        asked
    }

    kept! {
        /// If nobody says what files are made of, that's asked elsewhere, once, and noted there.
        #[kani::unwind(4)]
        #[kani::stub(std::vec::Vec::push, push)]
        #[kani::stub(get::Get::next_region, none_are_next)]
        #[kani::stub(Pieces::waiting, bytes)]
        #[kani::stub(Pieces::len, how_many)]
        #[kani::stub(Instant::now, now)]
        #[kani::stub(Instant::elapsed, elapsed)]
        fn what_nobody_answers_is_asked_elsewhere() {
            let mut t = any([None; 2]);
            let (mut lanes, of, mut out) = (two_lanes(), region(), nothing_said());
            let was = sess_about(&t, &of);
            assert!(t.learns(&mut lanes, &mut out).is_ok());
            let (n, on) = is_asked(&out.said, &of, &lanes);
            let now = sess_about(&t, &of);
            assert!(n <= 1 && now == on.or(was) && (n == 0 || was.is_some() && was != now));
            kani::cover!(n == 1, "it's asked elsewhere");
            kani::cover!(out.said.len() == 2, "both are");
            kani::cover!(n == 0 && now.is_some(), "it's not that long ago");
            std::mem::forget(out);
        }
    }

    kept! {
        /// One question after the other: each is asked once, and noted where it was. If the list can't
        /// be read, nothing is noted anew.
        #[kani::unwind(4)]
        #[kani::stub(std::vec::Vec::push, push)]
        #[kani::stub(get::Get::next_region, next_region)]
        #[kani::stub(Instant::now, now)]
        fn what_is_asked_about_is_noted() {
            let mut t = any([None; 2]);
            let (lanes, of, mut out) = (two_lanes(), region(), nothing_said());
            let was = sess_about(&t, &of);
            let next = t.asks_about_next(&lanes, &mut out);
            let (n, on) = is_asked(&out.said, &of, &lanes);
            let now = sess_about(&t, &of);
            assert!(n <= 1 && now == on.or(was));
            assert!(next.is_ok() || out.said.is_empty());
            kani::cover!(n == 1 && was.is_none(), "it's asked");
            kani::cover!(n == 0 && now.is_some(), "another one is asked, or none");
            kani::cover!(next.is_err(), "nobody knows which they are");
            std::mem::forget((next, out));
        }
    }

    fn text(_: std::fmt::Arguments<'_>) -> String {
        String::from(".")
    }

    fn unseek(_: &mut get::Get, _: &Region, _: &List) {}

    fn fails() -> Result<()> {
        match kani::any() {
            true => Ok(()),
            false => Err(Error::Closed),
        }
    }

    fn starts_over(_: &mut get::Get, _: &List) -> Result<()> {
        fails()
    }

    kept! {
        /// Some sessions end: whatever was asked for there isn't noted any more, and all else is.
        /// If it starts over, that's all of it.
        #[kani::unwind(4)]
        #[kani::stub(get::Get::unseek, unseek)]
        #[kani::stub(get::Get::starts_over, starts_over)]
        #[kani::stub(Pieces::put, pieces::known::put)]
        #[kani::stub(Pieces::place, pieces::known::place)]
        #[kani::stub(<PeerId as Same>::eq, shares::proofs::is_who)]
        #[kani::stub(Instant::now, now)]
        #[kani::stub(std::fmt::format, text)]
        fn what_ends_takes_its_notes_along() {
            let mut t = any(kani::any());
            t.page_from = maybe(|| (kani::any(), now()));
            let (at, of) = (kani::any(), region());
            let noted = |t: &Transfer| {
                [sess_of(t, at), sess_about(t, &of), t.page_from.map(|(on, _)| on)]
            };
            let was = noted(&t);
            let (over, gone): (bool, [u64; 2]) = kani::any();
            let ends = |on: u64| over || on == gone[0] || on == gone[1];
            match over {
                true => t.starts_over(),
                false => t.nothing_comes(ends),
            }
            let now = noted(&t);
            for n in 0..3 {
                assert!(now[n] == was[n].filter(|on| !ends(*on)));
                kani::cover!(was[n].is_some() && now[n].is_none() && !over, "it came from there");
                kani::cover!(now[n].is_some(), "it comes from elsewhere");
            }
            assert!(!over || t.regions.is_empty() && t.inflight.is_empty());
            kani::cover!(over && t.folder == Folder::New, "it can't start over yet");
        }
    }

    kept! {
        /// Someone says of two pieces that they don't come. If that's who was asked last, they aren't
        /// noted any more. If it was asked for elsewhere since, that still counts.
        #[kani::unwind(4)]
        #[kani::stub(Pieces::put, pieces::known::put)]
        #[kani::stub(Pieces::place, pieces::known::place)]
        fn only_who_was_asked_last_can_say_no() {
            let mut t = any(kani::any());
            let (at, on, [a, b]): (_, _, [At; 2]) = kani::any();
            let was = sess_of(&t, at);
            t.hears_without(on, &[a, b], &[]);
            let now = sess_of(&t, at);
            let its = (a.0 == at || b.0 == at) && was == Some(on);
            assert!(now == was.filter(|_| !its));
            kani::cover!(its && !t.inflight.is_empty(), "they send the other one");
            kani::cover!(its && t.inflight.is_empty(), "both don't come");
            kani::cover!(!its && a.0 == at && now.is_some(), "it was asked for elsewhere");
        }
    }

    fn nowhere(_: &mut Transfer, _: u64, _: u32) -> Vec<get::Write> {
        Vec::new()
    }

    kept! {
        /// If there's no room for all that comes, whatever was asked for and isn't longer than that is
        /// let in still, once.
        #[kani::unwind(4)]
        #[kani::stub(std::vec::Vec::push, push)]
        #[kani::stub(std::vec::Vec::extend_from_slice, push_all)]
        #[kani::stub(Full::takes, room)]
        fn what_was_asked_for_has_room() {
            let t = any(kani::any());
            let (at, a, b) = kani::any();
            unsafe { AT = at };
            let asked = t.inflight.get(&at).is_some_and(|c| c.len > 0);
            let all = line::known::full(t.load());
            let (what, data) = t.only_asked(vec![(a, 1), (b, 1)], vec![0; 2], &all);
            let n = count(&what);
            let its = u32::from(a == at) + u32::from(b == at);
            assert!(n <= its && (!asked || its == 0 || n > 0));
            assert!(data.len() == what.len(), "it's something else that's let in");
            kani::cover!(asked && its == 1 && what.len() == 1, "only this one is");
            kani::cover!(asked && its == 2 && n == 1, "it comes twice, and there's room for one");
            kani::cover!(its > 0 && n == 0, "nobody asked for it");
            std::mem::forget((what, data));
        }
    }

    /// Whether there is any depends on much else.
    fn room(_: &Full, _: u64, _: u64, _: u64) -> bool {
        kani::any()
    }

    fn all_of_it(_: &Transfer, what: Vec<At>, data: Vec<u8>, _: &Full) -> (Vec<At>, Vec<u8>) {
        (what, data)
    }

    kept! {
        /// Whatever is let in isn't noted any more, whoever sends it and if it's wanted or not. All else
        /// is noted as before.
        #[kani::unwind(4)]
        #[kani::stub(Transfer::only_asked, all_of_it)]
        #[kani::stub(Transfer::places, nowhere)]
        #[kani::stub(Pieces::put, pieces::known::put)]
        #[kani::stub(Pieces::place, pieces::known::place)]
        fn what_comes_is_not_waited_for() {
            let mut t = any(kani::any());
            let (at, a, b) = kani::any();
            let was = sess_of(&t, at);
            let all = line::known::full(t.load());
            std::mem::forget(t.expects(None, vec![(a, 1), (b, 1)], Vec::new(), &all, None));
            let now = sess_of(&t, at);
            let its = a == at || b == at;
            assert!(now == was.filter(|_| !its));
            kani::cover!(its && was.is_some() && t.inflight.is_empty(), "it's one of them");
            kani::cover!(a == b && its && was.is_some(), "it comes twice at once");
            kani::cover!(!its && was.is_some(), "others come");
        }
    }

    kept! {
        /// The same if it has to be changed back first.
        #[kani::unwind(4)]
        #[kani::stub(Pieces::put, pieces::known::put)]
        #[kani::stub(Pieces::place, pieces::known::place)]
        fn what_comes_packed_is_not_waited_for() {
            let mut t = any(kani::any());
            let (at, of): (u64, At) = kani::any();
            t.line = line::known::line(maybe(kani::any));
            let was = sess_of(&t, at);
            let all = line::known::full(t.load());
            let packed = Packed { at: of, by: Vec::new(), data: Vec::new() };
            let goes = t.comes_packed(packed, &all);
            let now = sess_of(&t, at);
            assert!(now == was.filter(|_| of.0 != at));
            kani::cover!(of.0 == at && was.is_some() && goes.is_some(), "it's changed back");
            kani::cover!(of.0 == at && was.is_some() && goes.is_none(), "nobody wants it any more");
            kani::cover!(now.is_some(), "it's another one");
            std::mem::forget(goes);
        }
    }

    fn not_these(_: &mut Transfer, _: &[Not]) -> Result<Ranges> {
        fails().map(|()| Ranges::default())
    }

    fn known(
        _: &mut get::Get,
        _: &Region,
        _: Vec<(u32, Hash)>,
        _: &Ranges,
        _: &List,
    ) -> Result<get::Few<Piece>> {
        match kani::any() {
            0u8 => Ok(Default::default()),
            1 => Err(ErrorKind::Other.into()).map_err(Error::Io),
            _ => Err(Error::Closed),
        }
    }

    fn hold(_: &mut get::Get, _: Range<u64>, _: Why, _: Option<String>, _: &List) -> Result<()> {
        fails()
    }

    kept! {
        /// Whoever was asked says what some files are made of, or that they can't, or nonsense: nobody
        /// waits for that any more, but for all else that was asked.
        #[kani::unwind(4)]
        #[kani::stub(get::Get::unseek, unseek)]
        #[kani::stub(get::Get::known, known)]
        #[kani::stub(get::Get::hold, hold)]
        #[kani::stub(Transfer::not_these, not_these)]
        #[kani::stub(Instant::now, now)]
        #[kani::stub(std::fmt::format, text)]
        fn what_is_answered_is_not_asked() {
            let mut t = any([None; 2]);
            let (its, of) = (region(), region());
            let was = sess_about(&t, &of);
            let cuts = Vec::new();
            let not = [Not { files: 0..1, why: Why::Left, said: 0 }];
            let not = &not[..kani::any_where(|n| *n <= 1)];
            std::mem::forget(t.hears_cuts(&its, cuts, not, |_| kani::any()));
            let now = sess_about(&t, &of);
            // If the list can't be read, it's noted until it starts over.
            assert!(now == was.filter(|_| its != of) || t.folder == Folder::New && now == was);
            kani::cover!(its == of && was.is_some(), "it's this one");
            kani::cover!(its != of && was.is_some(), "it's another one");
        }
    }
}
