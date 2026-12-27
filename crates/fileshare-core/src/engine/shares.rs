//! Several people who are sent the same files pass on to each other what they
//! have, if all of them have agreed to that. The sender then sends each piece
//! only once or so, however many they are.
//!
//! To each it stays a transfer from the sender, who decides what's in it: every
//! chunk is checked against what they signed, whoever it came from. Nobody
//! depends on the others either. What one of them has and doesn't send is asked
//! of someone else, in the end of the sender.
//!
//! Each begins with other pieces (see [`rank`]), says what it has as it comes,
//! and asks the sender only for what none of those it's connected to has.

use super::{marks::Marks, *};
use crate::wire::Sharing;

/// So many chunks that follow each other are one piece: about 1 MiB. In tests
/// each chunk is one, or it'd take too many for all that can happen.
const PIECE: u64 = if cfg!(test) { 1 } else { 16 };
/// How large such a piece is, give or take.
const LARGE: u64 = (PIECE * 64) << 10;
/// To how many of the others a device connects by itself. Each has others, so
/// everything gets to everyone.
const NEAR: usize = 8;
/// How long someone isn't asked for anything after the first time that nothing
/// came. Each time it's twice as long.
const REST: Duration = Duration::from_secs(10);
/// How long the others wait for what someone has asked for already, or twice
/// that. And how often it may take longer until nobody waits for them any more.
const SOON: Duration = Duration::from_secs(5);
const LATE: u32 = 3;
/// How long what's all here is kept for the others if nobody says that they have
/// it too.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// How long nobody looks again for something to ask someone for, unless they
/// have more.
const DRY: Duration = Duration::from_secs(1);
/// How much later than it should something may come.
const PATIENCE: Duration = Duration::from_secs(2);
/// How often someone may leave, begin anew or take back what they said. Nobody
/// does so that often, but who wants to keep this device busy.
const MOODS: u32 = 1000;
/// How often one of the others can have all of it from here, and how much more:
/// what's on its way when a connection ends comes again.
const TIMES: u64 = 3;
const SPARE: u64 = 16 << 20;

/// The others who are sent the same as in one transfer.
pub(super) struct Swarm {
    /// What it's called among them.
    pub id: TransferId,
    me: PeerId,
    /// In order, with this device but without the sender.
    with: Vec<PeerId>,
    /// Which of so many this device is, as the sender said last. For the
    /// sender: what it said to this one.
    turn: Option<(u32, u32)>,
    /// How far it got with what to ask the sender for: see [`takes`].
    round: u8,
    /// Those to connect to, of those who take part, as the sender said.
    near: Vec<PeerId>,
    others: HashMap<PeerId, Other>,
    /// Where each file's chunks begin in what the others have, and the end.
    base: Vec<u64>,
    /// With which piece each file begins.
    pieces: Vec<u64>,
    /// Files whose chunks one of the others lists, while the sender is away.
    lists: HashMap<u32, PeerId>,
    /// Whether the others know that this device takes part.
    here: bool,
    /// When what they've asked for was looked through last.
    looked: Instant,
    /// How many of them are there, as the user was told.
    told: u32,
    /// Bytes that came from the others, and went to them.
    pub got: u64,
    pub given: u64,
}

#[derive(Default)]
pub(super) struct Other {
    /// The chunks they have.
    has: Marks,
    /// Those they've asked someone for: lately, and before that.
    asked: [Marks; 2],
    /// Those that didn't come. Nobody waits for this one to get them once more.
    broken: Marks,
    /// How far it got with what to ask them for: see [`takes`].
    round: u8,
    /// They want to know what comes.
    here: bool,
    /// How far looking for something to ask them for got.
    far: Option<(u32, u64)>,
    /// There was nothing to ask them for: when to look again.
    dry: Option<Instant>,
    /// Until when they aren't asked because nothing came.
    rest: Option<Instant>,
    past: Past,
}

/// What someone is remembered for, also if they leave and come back, and in the
/// next part.
#[derive(Clone, Copy, Default)]
struct Past {
    /// How often what they asked for didn't come soon.
    late: u32,
    /// How often nothing came of what they were asked for.
    fails: u32,
    /// How often they left, began anew or took back what they said, and when
    /// last.
    moods: u32,
    mood: Option<Instant>,
    /// How many bytes went to them.
    given: u64,
}

impl Other {
    /// Whether it's still likely that they mean it. One reason can be told many
    /// times at once, for each file.
    fn may(&mut self) -> bool {
        let past = &mut self.past;
        let new = (past.mood).is_none_or(|at| at.elapsed() > Duration::from_secs(1));
        if new {
            past.mood = Some(Instant::now());
            past.moods += 1;
        }
        past.moods <= MOODS
    }

    /// What they asked for doesn't come.
    fn breaks(&mut self, asked: &Marks) {
        if self.broken.is_empty() {
            self.broken = Marks::new(asked.len());
        }
        self.broken.set_from(asked, &self.has);
    }

    fn is_there(&self, now: Instant) -> bool {
        self.has.count() > 0 && self.rest.is_none_or(|at| at <= now)
    }

    fn is_dry(&self, now: Instant) -> bool {
        self.dry.is_some_and(|at| at > now)
    }
}

/// What someone says who takes part in this, so that nobody else hears what it's
/// called, and could ask for it: only those who were sent it too know that.
pub(super) fn greeting(id: &TransferId, from: &PeerId, to: &PeerId) -> TransferId {
    let mut h = blake3::Hasher::new_derive_key("fileshare v2 share here");
    h.update(&id.0).update(&from.0).update(&to.0);
    TransferId(h.finalize().as_bytes()[..16].try_into().unwrap())
}

/// Which of `n` in a row the one `at` this place connects to: if there are many,
/// some on both sides, each further away than the last.
fn near(at: usize, n: usize) -> Vec<usize> {
    if n <= NEAR + 1 {
        return (1..n).map(|by| (at + by) % n).collect();
    }
    let steps = (0..NEAR / 2).map(|i| 1usize << i);
    let mut all: Vec<_> = steps.flat_map(|by| [by % n, n - by % n]).collect();
    all.sort_unstable();
    all.dedup();
    all.into_iter().map(|by| (at + by) % n).collect()
}

/// When it's this one's turn to be asked for: first those that are all one's
/// own, then a share of what the others have left. The last ones are anyone's.
fn rank(piece: u64, (nth, of): (u32, u32)) -> u8 {
    let (nth, of) = (nth as u64, of.max(1) as u64);
    match piece {
        p if p % of == nth => 0,
        p if p / of % of == nth => 1,
        _ => 2,
    }
}

/// Whether to ask the sender for a chunk in this round, or one of the others who
/// has it. First that it gets to everyone who takes part, sent once by those who
/// have it: each asks for another piece, and nobody for what someone else has
/// `asked` for, and will have soon. Then that nobody waits: the sender is asked
/// for what others `have` only once there's nothing else to ask it for.
fn takes(sender: bool, round: u8, rank: u8, have: bool, asked: bool) -> bool {
    match (sender, round) {
        (true, 0..=2) => !asked && !have && rank <= round,
        (true, _) => !asked && rank + 3 <= round,
        (false, 0..=2) => !asked && rank <= round,
        (false, _) => true,
    }
}

/// The last round for the sender, and for the others.
const LAST: [u8; 2] = [5, 3];

/// Also these, of files whose chunks begin at `base`. Which of them are new.
/// They're in order: or else it would take long to look at the same again and
/// again.
fn note(to: &mut Marks, base: &[u64], ranges: &[ChunkRange]) -> Vec<(u64, u64)> {
    if to.is_empty() {
        *to = Marks::new(*base.last().unwrap());
    }
    let (mut new, mut last) = (Vec::new(), 0);
    for r in ranges {
        if r.start < last {
            break;
        }
        last = r.start.saturating_add(r.count.into());
        let (start, end) = (r.start.min(to.len()), last.min(to.len()));
        let first = to.next_missing(start).filter(|at| *at < end);
        new.extend(first.map(|at| (at, end)));
        to.set_range(start, end);
    }
    new
}

/// As much as fits into a message each.
fn split(all: Vec<(u64, u64)>) -> Vec<Vec<ChunkRange>> {
    let range = |&(start, end): &(u64, u64)| ChunkRange {
        start,
        count: (end - start) as u32,
    };
    let all = all.chunks(MAX_RANGES);
    all.map(|some| some.iter().map(range).collect()).collect()
}

/// What to ask someone for.
pub(super) enum Choice<'a> {
    All,
    Some {
        swarm: &'a Swarm,
        /// One of the others, and not the sender.
        other: Option<&'a Other>,
        who: Option<&'a PeerId>,
        /// The sender is away.
        alone: bool,
        /// What those that are there have, and who has asked for something
        /// that isn't there yet.
        have: Vec<&'a Marks>,
        asked: Vec<&'a Other>,
    },
}

impl Choice<'_> {
    pub fn is(&self, file: u32, index: u64) -> bool {
        let Self::Some {
            swarm: s,
            other,
            have,
            asked,
            ..
        } = self
        else {
            return true;
        };
        let at = s.at(file, index);
        if other.is_some_and(|o| !o.has.get(at)) {
            return false;
        }
        let have = have.iter().any(|has| has.get(at));
        let comes = |o: &&Other| {
            let asked = o.asked.iter().any(|a| a.get(at));
            asked && !o.has.get(at) && !o.broken.get(at)
        };
        let asked = asked.iter().any(comes);
        let (rank, round) = (
            rank(s.pieces[file as usize] + index / PIECE, s.turn()),
            other.map_or(s.round, |o| o.round),
        );
        takes(other.is_none(), round, rank, have, asked)
    }

    /// Whether they're asked for what a file is made of.
    pub fn lists(&self, file: u32) -> bool {
        let Self::Some {
            swarm: s,
            other: Some(o),
            who,
            alone,
            ..
        } = self
        else {
            return true;
        };
        let f = file as usize;
        let free = s.lists.get(&file).is_none_or(|p| Some(p) == *who);
        *alone && free && o.has.count_in(s.base[f], s.base[f + 1]) > 0
    }
}

impl Swarm {
    pub fn new(m: &Manifest, me: PeerId) -> Option<Box<Self>> {
        let (id, share) = (m.shared()?, m.share.as_ref()?);
        let mut with = share.with.clone();
        with.push(me);
        with.retain(|p| *p != m.sender);
        with.sort_unstable();
        with.dedup();
        let mut at = 0;
        let ends = (0..m.files.len()).map(|f| {
            at += m.most_chunks(f);
            at
        });
        let base = [0].into_iter().chain(ends).collect();
        let mut size = 0;
        let pieces = m.files.iter().map(|f| {
            size += f.size;
            (size - f.size) / LARGE
        });
        let pieces = pieces.collect();
        Some(Box::new(Self {
            id,
            me,
            with,
            turn: None,
            round: 0,
            near: Vec::new(),
            others: HashMap::new(),
            base,
            pieces,
            lists: HashMap::new(),
            here: false,
            looked: Instant::now(),
            told: 0,
            got: 0,
            given: 0,
        }))
    }

    /// Until the sender has said who takes part, that's everyone.
    fn turn(&self) -> (u32, u32) {
        let mine = || self.with.binary_search(&self.me).unwrap_or(0) as u32;
        self.turn
            .unwrap_or_else(|| (mine(), self.with.len() as u32))
    }

    fn at(&self, file: u32, index: u64) -> u64 {
        self.base[file as usize] + index
    }

    /// The part before this was `old`, of so many bytes: what's known of the
    /// others from there still counts. `were`: who was in it at first.
    pub fn follows(&mut self, old: &Self, were: &[PeerId], bytes: u64) {
        self.with
            .retain(|p| old.with.contains(p) || !were.contains(p));
        for (who, o) in &old.others {
            let mut past = o.past;
            past.given = past.given.saturating_sub(bytes.saturating_mul(TIMES));
            self.others.entry(*who).or_default().past = past;
        }
    }

    /// How long they have for a page of a list, before others are asked for it.
    pub fn patience(&self, who: &PeerId) -> Duration {
        let fails = self.others.get(who).map_or(0, |o| o.past.fails);
        super::paths::PATIENCE * (1 << fails.min(5))
    }

    /// How many of the others are there.
    fn count(&self) -> u32 {
        let there = |o: &&Other| o.here || o.has.count() > 0;
        self.others.values().filter(there).count() as u32
    }

    pub fn has(&self, who: &PeerId) -> bool {
        self.others.contains_key(who)
    }

    /// Everyone but this device that something of it may be on its way from.
    pub fn others(&self) -> impl Iterator<Item = &PeerId> {
        self.others.keys()
    }

    /// Those to connect to. The sender knows who's there: if they're away, it may
    /// be others too.
    fn near(&self, alone: bool) -> Vec<PeerId> {
        let some = self.with.binary_search(&self.me).ok();
        let some = some.filter(|_| alone || self.near.is_empty());
        let some = some.map_or(Vec::new(), |at| near(at, self.with.len()));
        let some = some.into_iter().map(|n| self.with[n]);
        self.near.iter().copied().chain(some).collect()
    }

    /// What to ask one of them for, or the sender. `alone`: they're away.
    pub fn choice<'a>(&'a self, who: Option<&'a PeerId>, alone: bool, now: Instant) -> Choice<'a> {
        let there = self.others.values().filter(|o| o.is_there(now));
        let soon = self.others.values().filter(|o| o.past.late < LATE);
        let asked = soon.filter(|o| o.asked.iter().any(|a| a.count() > 0));
        Choice::Some {
            swarm: self,
            other: who.and_then(|who| self.others.get(who)),
            who,
            alone,
            have: there.map(|o| &o.has).collect(),
            asked: asked.collect(),
        }
    }

    pub fn far(&mut self, who: &PeerId) -> Option<&mut Option<(u32, u64)>> {
        self.others.get_mut(who).map(|o| &mut o.far)
    }

    /// Nothing is left to ask them for. Whether to look once more.
    pub fn found_nothing(&mut self, who: Option<&PeerId>, now: Instant) -> bool {
        let Some(who) = who else {
            let more = self.round < LAST[0];
            self.round += u8::from(more);
            return more;
        };
        let Some(o) = self.others.get_mut(who) else {
            return false;
        };
        let more = o.round < LAST[1];
        o.round = if more { o.round + 1 } else { 0 };
        o.dry = (!more).then_some(now + DRY);
        more
    }

    /// What someone asked for should be there by now.
    fn look(&mut self, now: Instant) {
        if now.duration_since(self.looked) < SOON {
            return;
        }
        self.looked = now;
        for o in self.others.values_mut() {
            let [lately, before] = std::mem::take(&mut o.asked);
            // Who says that without end isn't believed any more.
            let late = &mut o.past.late;
            *late = match before.has_more(&o.has) {
                true => (*late + 1).min(2 * LATE),
                false => late.saturating_sub(1),
            };
            o.breaks(&before);
            o.asked[1] = lately;
        }
    }

    /// These chunks, for the others. `count`: how many a file has.
    fn ranges(
        &self,
        mut chunks: Vec<(u32, u64)>,
        count: impl Fn(usize) -> Option<u64>,
    ) -> Vec<Vec<ChunkRange>> {
        chunks.sort_unstable();
        chunks.dedup();
        let mut all: Vec<(u64, u64)> = Vec::new();
        for (file, index) in chunks {
            let (f, at) = (file as usize, self.at(file, index));
            let end = match count(f) == Some(index + 1) {
                true => self.base[f + 1],
                false => at + 1,
            };
            match all.last_mut() {
                Some(last) if last.1 == at => last.1 = end,
                _ => all.push((at, end)),
            }
        }
        split(all)
    }

    /// Something that was on its way has to be asked for again.
    pub fn lost_some(&mut self) {
        self.others.values_mut().for_each(|o| o.dry = None);
    }
}

impl Shared {
    pub(super) fn of(share: &Share) -> Self {
        Self {
            id: share.id,
            others: 0,
            here: 0,
            got: 0,
            given: 0,
        }
    }
}

/// What's all here of a transfer that's over, for the others.
pub(super) struct Keeps {
    /// What it's called among them, and those of them who are there.
    id: TransferId,
    others: HashSet<PeerId>,
    /// How many bytes went to each, and how many it is.
    given: HashMap<PeerId, u64>,
    size: u64,
    /// The transfer, as its user knows it, and as the sender does.
    shown: TransferId,
    own: TransferId,
    sender: PeerId,
    files: Vec<Kept>,
    has: Vec<Vec<ChunkRange>>,
    until: Instant,
    /// Also over a metered connection. If not: whether it waits for another.
    metered: bool,
    held: bool,
}

/// A file of it.
struct Kept {
    at: Option<PathBuf>,
    chunks: Option<Arc<Chunks>>,
    worth: bool,
}

/// Where one of the others can have something from.
enum Of<'a> {
    Kept(&'a Keeps),
    Going(&'a Transfer),
}

impl<'a> Of<'a> {
    fn list(&self, f: usize) -> Option<&'a Arc<Chunks>> {
        match self {
            Self::Kept(k) => k.files.get(f)?.chunks.as_ref(),
            Self::Going(t) => t.chunks.get(f)?.as_ref(),
        }
    }

    /// If it's here.
    fn chunk(&self, file: u32, index: u64) -> Option<(u64, u32, Hash)> {
        let here = match self {
            Self::Kept(_) => true,
            Self::Going(t) => t.is_here(file, index),
        };
        self.list(file as usize).filter(|_| here)?.get(index)
    }

    /// Whether they've been given all of it several times.
    fn had_enough(&self, who: &PeerId) -> bool {
        let (given, size) = match self {
            Self::Kept(k) => (k.given.get(who).copied(), k.size),
            Self::Going(t) => {
                let o = t.swarm.as_ref().and_then(|s| s.others.get(who));
                (o.map(|o| o.past.given), t.manifest.total_size())
            }
        };
        given.unwrap_or(0) > size.saturating_mul(TIMES) + SPARE
    }

    fn gives(&self, req: &ServeReq) -> Option<Gives> {
        let (from, len, hash) = self.chunk(req.file, req.index)?;
        let at = match self {
            Self::Kept(k) => {
                let at = k.files[req.file as usize].at.iter();
                at.map(|at| (at.clone(), from)).collect()
            }
            Self::Going(t) => t.stored(req.file, req.index),
        };
        let worth = self.worth(req.file as usize);
        Some(Gives {
            at,
            len,
            hash,
            worth,
        })
    }

    /// Whether it's likely to get smaller.
    fn worth(&self, f: usize) -> bool {
        match self {
            Self::Kept(k) => k.files.get(f).is_some_and(|f| f.worth),
            Self::Going(t) => t.worth_compressing(f),
        }
    }
}

/// Where a chunk is that was asked for.
struct Gives {
    at: Vec<(PathBuf, u64)>,
    len: u32,
    hash: Hash,
    worth: bool,
}

impl Transfer {
    /// What its user is told about the others.
    pub(super) fn sent_together(&self) -> Option<Shared> {
        let picked = self.rec.picked.as_ref().and_then(|p| p.share.as_ref());
        let share = self.manifest.share.as_ref().or(picked)?;
        let shared = Shared::of(share);
        let theirs = self.swarm.as_ref();
        Some(match theirs.filter(|_| self.rec.role == Role::Receiver) {
            None => shared,
            Some(s) => Shared {
                // Also who isn't asked any more.
                others: (share.with.iter())
                    .filter(|p| **p != s.me && **p != self.rec.peer)
                    .count() as u32,
                here: match self.rec.status.is_final() {
                    true => 0,
                    false => s.told,
                },
                got: s.got,
                given: s.given,
                ..shared
            },
        })
    }

    /// Whether the others can have what's here.
    fn gives(&self) -> bool {
        self.swarm.is_some()
            && self.rec.role == Role::Receiver
            && self.rec.status == Status::Active
            && !self.local_paused()
    }

    /// Nothing comes on these connections: ask for it again, whoever has it.
    pub(super) fn nothing_comes(&mut self, on: impl Fn(u64) -> bool) {
        self.inflight.retain(|_, c| !on(c.sess));
        self.hash_inflight
            .retain(|_, (_, sess, size)| *size == KEPT || !on(*sess));
        if let Some(s) = &mut self.swarm {
            s.lost_some();
        }
    }

    /// Nothing comes from them for now.
    pub(super) fn rests(&mut self, who: &PeerId, sessions: &[Sess]) {
        self.nothing_comes(|on| sessions.iter().any(|s| s.id == on));
        let Some(s) = &mut self.swarm else { return };
        if let Some(o) = s.others.get_mut(who) {
            o.rest = Some(Instant::now() + REST * (1 << o.past.fails.min(8)));
            o.past.fails += 1;
        }
        self.unlist(who);
    }

    /// What they said of what files are made of doesn't count any more, nor does
    /// what they're about to.
    fn unlist(&mut self, who: &PeerId) {
        let Some(s) = &mut self.swarm else { return };
        for (f, _) in s.lists.extract_if(|_, p| p == who) {
            self.hash_inflight
                .retain(|file, (.., size)| *file != f || *size == KEPT);
            if let Some(Some(rf)) = self.files.get_mut(f as usize) {
                (rf.partial, rf.listed) = Default::default();
            }
        }
    }

    /// They're gone, or don't take part any more. `wrong`: they never do again.
    pub(super) fn leaves(&mut self, who: &PeerId, wrong: bool) {
        self.unlist(who);
        let Some(s) = &mut self.swarm else { return };
        s.lost_some();
        if wrong {
            s.with.retain(|p| p != who);
            s.others.remove(who);
        } else if let Some(o) = s.others.get_mut(who) {
            for asked in std::mem::take(&mut o.asked) {
                o.breaks(&asked);
            }
            *o = Other {
                broken: std::mem::take(&mut o.broken),
                past: o.past,
                ..Default::default()
            };
        }
    }

    /// Something that was asked of them came, and was right.
    pub(super) fn thanks(&mut self, who: &PeerId) {
        let o = self.swarm.as_mut().and_then(|s| s.others.get_mut(who));
        if let Some(o) = o {
            o.past.fails = 0;
        }
    }

    /// Nobody asks anyone for it any more.
    pub(super) fn alone(&mut self) {
        if let Some(s) = &mut self.swarm {
            (s.others, s.lists) = Default::default();
        }
    }

    /// The others needn't ask for what was just asked for.
    pub(super) fn tells_asked(&self, asks: &[(usize, Msg)], say: impl Fn(&PeerId, Msg)) {
        let Some(s) = &self.swarm else { return };
        let mut who = s.others.iter().filter(|(_, o)| o.here).peekable();
        if who.peek().is_none() {
            return;
        }
        let chunks = asks.iter().filter_map(|(_, m)| match m {
            Msg::Request { file, ranges, .. } => Some((*file, ranges)),
            _ => None,
        });
        let chunks = chunks.flat_map(|(f, ranges)| {
            let all = ranges
                .iter()
                .flat_map(|r| r.start..r.start + r.count as u64);
            all.map(move |i| (f, i))
        });
        let ranges = s.ranges(chunks.collect(), |f| self.file_chunk_count(f));
        for (p, _) in who {
            for ranges in ranges.clone() {
                let what = Sharing::Asked { ranges };
                say(p, Msg::Shares { id: s.id, what });
            }
        }
    }

    /// All that's here, for the others. Once it's over only what has its place.
    fn has(&self, s: &Swarm, over: bool) -> Vec<Vec<ChunkRange>> {
        let mut all: Vec<(u64, u64)> = Vec::new();
        for f in 0..self.manifest.files.len() {
            let (from, to) = (s.base[f], s.base[f + 1]);
            let whole = self.rec.finished.get(f).is_some_and(|at| at.is_some());
            let some = self.files[f]
                .as_ref()
                .filter(|_| !whole && !over)
                .map(|rf| &rf.bitmap);
            let runs = some
                .into_iter()
                .flat_map(|b| b.runs().map(|(i, n)| (i, i + n, b.len())));
            let runs = runs.map(|(start, end, len)| match end == len {
                true => (from + start, to),
                false => (from + start, from + end),
            });
            for (start, end) in whole.then_some((from, to)).into_iter().chain(runs) {
                match all.last_mut() {
                    Some(last) if last.1 == start => last.1 = end,
                    _ => all.push((start, end)),
                }
            }
        }
        split(all)
    }

    /// Whether something from there on isn't here yet, but wanted.
    fn lacks(&self, from: u64, to: u64) -> bool {
        let Some(s) = &self.swarm else { return false };
        let first = s.base.partition_point(|at| *at <= from).saturating_sub(1);
        let files = (first..self.files.len()).take_while(|f| s.base[*f] < to);
        let lacks = |f: usize| {
            let open = self.rec.finished[f].is_none().then_some(());
            let rf = open.and(self.files[f].as_ref());
            let [from, to] = [from, to].map(|at| at.saturating_sub(s.base[f]));
            rf.is_some_and(|rf| {
                let to = to.min(rf.bitmap.len());
                let here = rf.bitmap.count_in(from, to) == to.saturating_sub(from);
                self.chunks[f].is_none() || !here
            })
        };
        files.into_iter().any(lacks)
    }

    /// Whom to ask for something besides the sender.
    pub(super) fn asks(&self, now: Instant) -> Vec<PeerId> {
        let s = self.swarm.iter().flat_map(|s| &s.others);
        let some = s.filter(|(_, o)| o.is_there(now) && !o.is_dry(now));
        some.map(|(p, _)| *p).collect()
    }

    /// Who may list a file's chunks, as one of the others.
    pub(super) fn lists(&self, who: &PeerId, file: u32) -> bool {
        let s = self.swarm.as_ref();
        s.is_some_and(|s| s.lists.get(&file) == Some(who))
    }

    /// Whether a chunk of it is here.
    fn is_here(&self, file: u32, index: u64) -> bool {
        let f = file as usize;
        let whole = self.rec.finished.get(f).is_some_and(|at| at.is_some());
        let rf = self.files.get(f).and_then(|rf| rf.as_ref());
        whole || rf.is_some_and(|rf| rf.bitmap.get(index))
    }

    /// The sender is there: what the others said of what files are made of isn't
    /// needed.
    pub(super) fn sender_lists(&mut self) {
        let who: Vec<_> = self
            .swarm
            .iter()
            .flat_map(|s| s.lists.values())
            .copied()
            .collect();
        who.iter().for_each(|p| self.unlist(p));
    }

    /// One of the others was asked for what these files are made of.
    pub(super) fn asked_lists(&mut self, who: &PeerId, files: impl Iterator<Item = u32>) {
        if let Some(s) = &mut self.swarm {
            s.lists.extend(files.map(|f| (f, *who)));
        }
    }

    /// These went to one of the others.
    pub(super) fn gave(&mut self, chunks: &[OneOf], compressed: Option<bool>) {
        if let Some(s) = &mut self.swarm {
            s.given += chunks.iter().map(|c| u64::from(c.len)).sum::<u64>();
            self.untold = true;
        }
        for of in chunks.chunk_by(|a, b| a.file == b.file) {
            if let Some(z) = self.zstats.get_mut(of[0].file as usize) {
                z.note(compressed);
            }
        }
    }

    /// Chunks that come from someone else, but later than they would from here.
    pub(super) fn late(
        &self,
        lanes: &[Lane],
        of: Option<&PeerId>,
        now: Instant,
    ) -> Vec<((u32, u64), u64)> {
        let Some(s) = &self.swarm else {
            return Vec::new();
        };
        let choice = s.choice(of, false, now);
        let theirs = |c: &InFlight| lanes.iter().all(|l| l.sess != c.sess);
        let late = |c: &InFlight| {
            let here = lanes.iter().filter(|l| !l.benched);
            let here = here.filter_map(|l| l.finish(c.len)).reduce(f64::min);
            let wait = match now.duration_since(c.due) {
                over if over > PATIENCE => f64::INFINITY,
                _ => c.due.duration_since(now).as_secs_f64(),
            };
            here.map_or(wait.is_infinite(), |here| here * 2.0 < wait)
        };
        let all = self.inflight.iter().filter(|(at, c)| {
            theirs(c) && !self.writing.contains(at) && choice.is(at.0, at.1) && late(c)
        });
        let mut all: Vec<_> = all.map(|(at, c)| (*at, c.len)).collect();
        all.sort_unstable();
        all
    }

    fn keeps(&self, s: &Swarm) -> Keeps {
        let files = self.rec.finished.iter().zip(&self.chunks).enumerate();
        let files = files.map(|(f, (at, chunks))| Kept {
            at: at.clone(),
            chunks: chunks.clone(),
            worth: self.worth_compressing(f),
        });
        let others = s.others.iter().filter(|(_, o)| o.here);
        Keeps {
            id: s.id,
            given: s.others.iter().map(|(p, o)| (*p, o.past.given)).collect(),
            size: self.manifest.total_size(),
            others: others.map(|(p, _)| *p).collect(),
            shown: self.shown(),
            own: self.rec.id,
            sender: self.rec.peer,
            files: files.collect(),
            has: self.has(s, true),
            until: Instant::now() + KEEP,
            metered: self.rec.allow_metered,
            held: false,
        }
    }
}

impl State {
    /// What one of the others has. Whether that's something to ask them for now:
    /// with enough on its way that can wait.
    fn others_have(&mut self, own: &TransferId, ctx: &SessCtx, ranges: &[ChunkRange]) -> bool {
        let Some(t) = self.transfers.get_mut(own).filter(|t| !t.is_over()) else {
            return false;
        };
        let idle = t.inflight.values().all(|c| c.sess != ctx.sid);
        let Some(s) = t.swarm.as_mut() else {
            return false;
        };
        let o = s.others.entry(ctx.peer).or_default();
        let new = note(&mut o.has, &s.base, ranges);
        let wanted = new.into_iter().any(|(from, to)| t.lacks(from, to));
        let o = t.swarm.as_mut().and_then(|s| s.others.get_mut(&ctx.peer));
        if let Some(o) = o.filter(|_| wanted) {
            (o.dry, o.round) = (None, 0);
        }
        idle && wanted
    }

    /// One of the others changed their mind. Whether that's still taken.
    fn may(&mut self, own: &TransferId, who: &PeerId) -> bool {
        let s = self.transfers.get_mut(own).and_then(|t| t.swarm.as_mut());
        s.is_none_or(|s| s.others.entry(*who).or_default().may())
    }

    /// So much went to one of the others.
    pub(super) fn gave_to(&mut self, own: &TransferId, id: &TransferId, who: &PeerId, bytes: u64) {
        let given = match self.keeps.get_mut(id) {
            Some(k) => Some(k.given.entry(*who).or_default()),
            None => {
                let s = self.transfers.get_mut(own).and_then(|t| t.swarm.as_mut());
                s.map(|s| &mut s.others.entry(*who).or_default().past.given)
            }
        };
        if let Some(given) = given {
            *given += bytes;
        }
    }

    fn others_asked(&mut self, own: &TransferId, who: &PeerId, ranges: &[ChunkRange]) {
        let t = self.transfers.get_mut(own).filter(|t| !t.is_over());
        let s = t.and_then(|t| t.swarm.as_mut());
        if let Some((s, o)) = s.and_then(|s| Some((&s.base, s.others.get_mut(who)?))) {
            _ = note(&mut o.asked[0], s, ranges);
        }
    }

    /// It's all here: from now on it's only for the others.
    pub(super) fn keep_for_others(&mut self, id: &TransferId) {
        let t = self.transfers.get_mut(id);
        let Some(t) = t.filter(|t| t.rec.role == Role::Receiver) else {
            return;
        };
        let keeps = t.swarm.as_ref().filter(|s| s.with.len() > 1);
        let Some(keeps) = keeps.map(|s| t.keeps(s)) else {
            return;
        };
        let (chunks, last) = (&t.chunks, t.unreported.clone());
        let s = t.swarm.as_mut().unwrap();
        // They needn't know that anything changed.
        let here = std::mem::replace(&mut s.here, false);
        let who: Vec<_> = keeps.others.iter().filter(|_| here).copied().collect();
        let (id, last) = (s.id, s.ranges(last, |f| Some(chunks[f].as_ref()?.count())));
        self.keeps.insert(id, keeps);
        for p in who {
            for ranges in last.clone() {
                let what = Sharing::Has { ranges };
                self.say_to(&p, Msg::Shares { id, what });
            }
        }
    }

    pub(super) fn keep_no_more(&mut self, shown: &TransferId) {
        self.keeps.retain(|_, k| k.shown != *shown);
    }

    fn say_to(&self, who: &PeerId, m: Msg) {
        let mut all = self.sessions(who).iter();
        if let Some(s) = all.find(|s| s.feats.has(FEAT_SHARES)) {
            s.ctl.send(m);
        }
    }

    /// Which of so many they are, and whom to connect to, unless they know.
    fn say_turn(&mut self, who: &PeerId, id: TransferId, (nth, of): (u32, u32), near: Vec<PeerId>) {
        let t = self.transfers.get_mut(&id);
        let Some(s) = t.and_then(|t| t.swarm.as_mut()) else {
            return;
        };
        let new = s.turn.replace((nth, of)) != Some((nth, of)) || s.near != near;
        if new {
            s.near = near.clone();
            let what = Sharing::Turn { nth, of, near };
            self.say_to(who, Msg::Shares { id, what });
        }
    }
}

impl Node {
    /// The transfer that `peer` may speak of with this id, as one of the others
    /// who are sent the same: both have agreed to that, with the sender.
    pub(super) fn shared(&self, st: &State, peer: &PeerId, id: &TransferId) -> Option<TransferId> {
        let theirs = |t: &&Transfer| t.swarm.as_ref().is_some_and(|s| s.with.contains(peer));
        let all = st.transfers.shared(id).filter(theirs);
        // Someone else may have sent the same, or the sender did it again.
        let going = |t: &&Transfer| (t.gives(), t.rec.created_at, t.rec.id);
        let all = all.filter(|t| self.agreed(&t.rec.peer, peer));
        all.max_by_key(going).map(|t| t.rec.id)
    }

    /// Whether this device takes from `other` what `sender` sends, and gives.
    fn agreed(&self, sender: &PeerId, other: &PeerId) -> bool {
        let me = self.peer_id();
        *other != me && self.inner.policy.share(&[&me, sender, other])
    }

    /// What one of the others may ask for.
    fn of<'a>(&self, st: &'a State, peer: &PeerId, id: &TransferId) -> Option<Of<'a>> {
        if let Some(k) = st.keeps.get(id) {
            return (!k.held && self.agreed(&k.sender, peer)).then_some(Of::Kept(k));
        }
        let t = st.transfers.get(&self.shared(st, peer, id)?)?;
        t.gives().then_some(Of::Going(t))
    }

    /// How long the chunks are that one of the others asks for, and whether
    /// they're likely to get smaller. 0: it isn't here.
    pub(super) fn sizes_shared(
        &self,
        st: &State,
        peer: &PeerId,
        all: &[ServeReq],
    ) -> Vec<(usize, bool)> {
        let of = all.first().and_then(|req| self.of(st, peer, &req.id));
        let Some(of) = of else { return Vec::new() };
        let size = |req: &ServeReq| {
            let len = of.chunk(req.file, req.index).map_or(0, |c| c.1);
            (len as usize, of.worth(req.file as usize))
        };
        all.iter().map(size).collect()
    }

    /// The same, if that's how it was meant.
    pub(super) fn is_others(&self, ctx: &SessCtx, id: &TransferId) -> Option<TransferId> {
        let st = self.inner.st.lock().unwrap();
        self.shared(&st, &ctx.peer, id)
    }

    /// Like `with_transfer`, or also for one of the `others`.
    pub(super) fn with_any<R>(
        &self,
        peer: &PeerId,
        id: &TransferId,
        others: bool,
        f: impl FnOnce(&mut State, TransferId) -> R,
    ) -> Option<R> {
        if !others {
            return self.with_transfer(peer, id, f);
        }
        let mut st = self.inner.st.lock().unwrap();
        st.transfers.get(id)?;
        Some(f(&mut st, *id))
    }

    /// A file's list of chunks can't be right, or couldn't be saved. If one of
    /// the others said it, the sender may still say the right one.
    pub(super) fn on_wrong_list(&self, id: &TransferId, file: u32, from: Option<PeerId>, e: Error) {
        match (from, e) {
            (Some(who), Error::Integrity(_)) => {
                self.gone(&mut self.inner.st.lock().unwrap(), id, &who, true);
                self.pump_of(id);
            }
            (_, e) => self.on_metadata_error(id, file, e),
        }
    }

    /// Some of what a file is made of, for one of the others.
    pub(super) fn shares_list(
        &self,
        ctx: &SessCtx,
        id: TransferId,
        file: u32,
        some: impl Fn(usize) -> std::ops::Range<usize>,
    ) -> Option<Vec<(u32, Hash)>> {
        let st = self.inner.st.lock().unwrap();
        let list = self.of(&st, &ctx.peer, &id)?.list(file as usize)?.list();
        Some(list[some(list.len())].to_vec())
    }

    /// The chunk one of the others asked for, if it's still there. If not, what
    /// to say.
    pub(super) fn read_shared(
        &self,
        peer: PeerId,
        req: &ServeReq,
    ) -> std::result::Result<Option<(Vec<u8>, String, bool)>, Msg> {
        let gives = {
            let st = self.inner.st.lock().unwrap();
            match self.of(&st, &peer, &req.id) {
                // Not even that's said: they'd only ask again.
                Some(of) if of.had_enough(&peer) => return Ok(None),
                Some(of) => of.gives(req),
                // Only not for now, which they hear in one.
                None => return Ok(None),
            }
        };
        let lost = |reason: &str| Msg::FileFailed {
            id: req.id,
            file: req.file,
            reason: reason.into(),
        };
        let gives = gives.ok_or_else(|| lost("It isn't here."))?;
        let mut read = gives.at.iter().filter_map(|(path, at)| {
            let mut buf = vec![0; gives.len as usize];
            waiting(|| read_source(path, &mut buf, *at)).ok()?;
            (manifest::chunk_hash(&buf) == gives.hash).then_some(buf)
        });
        let read = read.next().ok_or_else(|| lost("It isn't what it was."))?;
        Ok(Some((read, String::new(), gives.worth)))
    }

    /// It's about something several are sent.
    pub(super) fn is_shared(&self, id: &TransferId) -> bool {
        let st = self.inner.st.lock().unwrap();
        st.transfers.shared(id).next().is_some() || st.keeps.contains_key(id)
    }

    pub(super) fn on_shares(&self, ctx: &SessCtx, id: TransferId, what: Sharing) {
        let mut guard = self.inner.st.lock().unwrap();
        let st = &mut *guard;
        let (nth, of, near) = match what {
            Sharing::Turn { nth, of, near } => (nth, of, near),
            Sharing::Here { new } => return self.on_here(ctx, st, id, new),
            Sharing::Has { ranges } => {
                let own = self.shared(st, &ctx.peer, &id);
                let new = own.filter(|own| st.others_have(own, ctx, &ranges));
                drop(guard);
                return new.iter().for_each(|own| self.pump_of(own));
            }
            Sharing::Asked { ranges } => {
                if let Some(own) = self.shared(st, &ctx.peer, &id) {
                    st.others_asked(&own, &ctx.peer, &ranges);
                }
                return;
            }
            Sharing::Gone => {
                if let Some(own) = self.shared(st, &ctx.peer, &id) {
                    let wrong = !st.may(&own, &ctx.peer);
                    self.gone(st, &own, &ctx.peer, wrong);
                }
                return;
            }
        };
        if of == 0 {
            let theirs = |k: &Keeps| k.own == id && k.sender == ctx.peer;
            st.keeps.retain(|_, k| !theirs(k));
            return;
        }
        let ours = |t: &&mut Transfer| t.rec.peer == ctx.peer && t.rec.role == Role::Receiver;
        let t = st.transfers.get_mut(&id).filter(ours);
        if let Some(s) = t.and_then(|t| t.swarm.as_mut()) {
            if nth < of && s.turn.replace((nth, of)) != Some((nth, of)) {
                s.round = 0;
            }
            let theirs = near.into_iter().take(NEAR);
            s.near = theirs.filter(|p| s.with.contains(p)).collect();
        }
    }

    /// One of the others takes part, and asks what's here.
    fn on_here(&self, ctx: &SessCtx, st: &mut State, said: TransferId, new: bool) {
        let me = self.peer_id();
        let is = |id: &TransferId| greeting(id, &ctx.peer, &me) == said;
        if let Some(k) = st.keeps.values_mut().find(|k| is(&k.id)) {
            if self.agreed(&k.sender, &ctx.peer) {
                k.others.insert(ctx.peer);
                for ranges in k.has.iter().filter(|_| !k.held).cloned() {
                    let (id, what) = (k.id, Sharing::Has { ranges });
                    ctx.ctl.reply(Msg::Shares { id, what });
                }
            }
            return;
        }
        let ids = st.transfers.going().filter_map(|t| t.swarm.as_ref());
        let id = { ids }.map(|s| s.id).find(is);
        let own = id.and_then(|id| Some((id, self.shared(st, &ctx.peer, &id)?)));
        let Some((id, own)) = own else { return };
        let there = |s: &Swarm| s.others.get(&ctx.peer).is_some_and(|o| o.here);
        let there = st
            .transfers
            .get(&own)
            .and_then(|t| t.swarm.as_deref())
            .is_some_and(there);
        if there && !st.may(&own, &ctx.peer) {
            return self.gone(st, &own, &ctx.peer, true);
        }
        let t = st.transfers.get_mut(&own).filter(|t| t.gives());
        let Some(t) = t else { return };
        for ranges in t.has(t.swarm.as_ref().unwrap(), false) {
            let what = Sharing::Has { ranges };
            ctx.ctl.reply(Msg::Shares { id, what });
        }
        let s = t.swarm.as_mut().unwrap();
        s.others.entry(ctx.peer).or_default().here = true;
        if new {
            let (id, what) = (greeting(&id, &me, &ctx.peer), Sharing::Here { new: false });
            ctx.ctl.reply(Msg::Shares { id, what });
        }
    }

    /// They don't take part any more, or are gone. If they sent something else
    /// than what was asked for, for good.
    pub(super) fn gone(&self, st: &mut State, own: &TransferId, who: &PeerId, wrong: bool) {
        let theirs: Vec<_> = st.sessions(who).iter().map(|s| s.id).collect();
        let Some(t) = st.transfers.get_mut(own) else {
            return;
        };
        t.inflight.retain(|_, c| !theirs.contains(&c.sess));
        t.hash_inflight
            .retain(|_, (_, sess, size)| *size == KEPT || !theirs.contains(sess));
        t.leaves(who, wrong);
    }

    /// They don't have a file any more, or not as it was.
    pub(super) fn others_lost(&self, own: &TransferId, who: &PeerId, file: u32) {
        let mut st = self.inner.st.lock().unwrap();
        let st = &mut *st;
        if !st.may(own, who) {
            return self.gone(st, own, who, true);
        }
        let Some(t) = st.transfers.get_mut(own) else {
            return;
        };
        let theirs: Vec<_> = match st.sessions.get(who) {
            Some(all) => all.iter().map(|s| s.id).collect(),
            None => Vec::new(),
        };
        t.inflight
            .retain(|(f, _), c| *f != file || !theirs.contains(&c.sess));
        let Some(s) = &mut t.swarm else { return };
        s.lost_some();
        let f = file as usize;
        if let (Some(o), Some(&[from, to])) = (s.others.get_mut(who), s.base.get(f..f + 2)) {
            o.has.clear_range(from, to);
            // Some say again and again that they have it.
            if o.past.moods > 1 {
                o.rest = Some(Instant::now() + REST);
            }
        }
    }

    /// Someone new is there who understands this.
    pub(super) fn share_with(&self, st: &mut State, ctx: &SessCtx) {
        let mut say = Vec::new();
        for t in st.transfers.going_mut() {
            let Some(s) = &mut t.swarm else { continue };
            let theirs = s.with.contains(&ctx.peer);
            if t.rec.role == Role::Sender && t.rec.peer == ctx.peer {
                // They may not have heard it.
                s.turn = None;
            } else if s.here && theirs && self.agreed(&t.rec.peer, &ctx.peer) {
                let id = greeting(&s.id, &self.peer_id(), &ctx.peer);
                let what = Sharing::Here { new: false };
                say.push(Msg::Shares { id, what });
            }
        }
        say.into_iter().for_each(|m| ctx.ctl.send(m));
    }

    /// Every now and then: say what's new to the others, and to those this device
    /// sends to who is the how manieth. Whom to connect to, and which transfers
    /// more or fewer of them have a part in.
    pub(super) fn share_tick(
        &self,
        st: &mut State,
        now: Instant,
    ) -> (Vec<PeerId>, Vec<TransferId>) {
        st.keeps.retain(|_, k| k.until > now);
        let (me, holding) = (self.peer_id(), self.inner.policy.holding());
        let (mut say, mut wanted, mut changed) = (Vec::new(), Vec::new(), Vec::new());
        for (id, k) in &mut st.keeps {
            let held = holding && !k.metered;
            if held == std::mem::replace(&mut k.held, held) {
                continue;
            }
            let what: Vec<_> = match held {
                true => vec![Sharing::Gone],
                false => {
                    let has = k.has.iter().cloned();
                    has.map(|ranges| Sharing::Has { ranges }).collect()
                }
            };
            for p in &k.others {
                let all = what.iter().cloned();
                say.extend(all.map(|what| (*p, Msg::Shares { id: *id, what })));
            }
        }
        let mut sends: HashMap<TransferId, Sends> = HashMap::new();
        for t in st.transfers.going_mut() {
            let (peer, own, gives) = (t.rec.peer, t.rec.id, t.gives());
            let Some((s, share)) = t.swarm.as_mut().zip(t.manifest.share.as_ref()) else {
                continue;
            };
            if t.rec.role == Role::Sender {
                let all = sends.entry(s.id).or_default();
                all.of = Some(share.id);
                all.open |= !t.rec.status.is_final() && t.rec.status != Status::PartDone;
                let paused = t.rec.paused_local || t.held || t.rec.paused_remote;
                let shares = |s: &Sess| s.feats.has(FEAT_SHARES);
                let there = st.sessions.get(&peer);
                let there = there.is_some_and(|all| all.iter().any(shares));
                if there && t.rec.status == Status::Active && !paused {
                    all.to.push((peer, own));
                }
                continue;
            }
            let agreed = |p: &&PeerId| self.agreed(&peer, p);
            if gives {
                let alone = st.sessions.get(&peer).is_none_or(|all| all.is_empty());
                wanted.extend(s.near(alone).iter().filter(agreed));
            }
            if gives != std::mem::replace(&mut s.here, gives) {
                let all = s.with.iter().filter(agreed);
                say.extend(all.filter_map(|p| {
                    let (id, what) = match gives {
                        true => (greeting(&s.id, &me, p), Sharing::Here { new: true }),
                        // Whoever else is there doesn't know of it.
                        false => (s.id, s.others.get(p)?.here.then_some(Sharing::Gone)?),
                    };
                    Some((*p, Msg::Shares { id, what }))
                }));
            }
            s.look(now);
            let there = s.count();
            if std::mem::replace(&mut s.told, there) != there {
                changed.push(own);
            }
            if gives && !t.unreported.is_empty() {
                let count = |f: usize| Some(t.chunks[f].as_ref()?.count());
                let said = s.ranges(t.unreported.clone(), count);
                for (p, _) in s.others.iter().filter(|(_, o)| o.here) {
                    say.extend(said.iter().cloned().map(|ranges| {
                        let what = Sharing::Has { ranges };
                        (*p, Msg::Shares { id: s.id, what })
                    }));
                }
            }
        }
        for (p, m) in say {
            st.say_to(&p, m);
        }
        for (swarm, mut all) in sends {
            all.to.sort_unstable();
            let of = all.to.len();
            for (nth, (who, id)) in all.to.iter().enumerate() {
                let near = near(nth, of).into_iter().map(|n| all.to[n].0);
                st.say_turn(who, *id, (nth as u32, of as u32), near.collect());
            }
            let share = |p: &Prep| p.pending.share.as_ref().map(|s| s.id);
            let mut coming = st.preparing.values().filter(|p| p.is_coming());
            if !all.open && !coming.any(|p| share(p) == all.of) {
                let ours = |t: &&Transfer| t.swarm.as_ref().is_some_and(|s| s.id == swarm);
                let ours = st.transfers.values().filter(ours);
                let ours: Vec<_> = ours.map(|t| (t.rec.peer, t.rec.id)).collect();
                for (who, id) in ours {
                    st.say_turn(&who, id, (0, 0), Vec::new());
                }
            }
        }
        (wanted, changed)
    }

    /// Who may share with whom has changed.
    pub fn groups_changed(&self) {
        let mut st = self.inner.st.lock().unwrap();
        let mut gone = Vec::new();
        for t in st.transfers.going_mut() {
            let (sender, own) = (t.rec.peer, t.rec.id);
            let Some(s) = t.swarm.as_mut().filter(|s| s.here) else {
                continue;
            };
            // Said once more, to those who may only now.
            s.here = false;
            let there = s.others.iter().filter(|(_, o)| o.here);
            let no = there.filter(|(p, _)| !self.agreed(&sender, p));
            gone.extend(no.map(|(p, _)| (own, s.id, *p)));
        }
        for (own, id, p) in gone {
            let what = Sharing::Gone;
            st.say_to(&p, Msg::Shares { id, what });
            self.gone(&mut st, &own, &p, false);
        }
        drop(st);
        self.inner.wake.notify_one();
    }
}

/// What this device sends to several.
#[derive(Default)]
struct Sends {
    /// Who takes part, and which transfer it is to them.
    to: Vec<(PeerId, TransferId)>,
    /// Someone still needs something of it.
    open: bool,
    of: Option<TransferId>,
}

#[cfg(all(test, target_os = "linux"))]
fn ones(b: &Marks) -> Vec<u64> {
    b.ones()
}

#[cfg(all(test, target_os = "linux"))]
impl Swarm {
    /// All that decides what comes next, for `ideal.rs`: none is left out by
    /// mistake.
    pub fn words(&self) -> String {
        let Self {
            // They don't change.
            id: _,
            me: _,
            base: _,
            pieces: _,
            with,
            turn,
            near,
            round,
            others,
            lists,
            here,
            looked,
            told,
            // For people to read.
            got: _,
            given: _,
        } = self;
        let now = Instant::now();
        let mut out = format!(
            " swarm {with:?} {turn:?} {near:?} {round} here {here} {} told {told} lists {:?}",
            now.duration_since(*looked) >= SOON,
            BTreeMap::from_iter(lists),
        );
        for (who, o) in BTreeMap::from_iter(others) {
            let Other {
                has,
                asked,
                broken,
                round,
                here,
                far,
                dry,
                rest,
                past,
            } = o;
            let Past {
                late,
                // How long the next rest is.
                fails: _,
                moods,
                // A second time so soon doesn't count.
                mood,
                // Never enough to matter.
                given: _,
            } = past;
            let waits = [dry, rest].map(|at| at.is_some_and(|at| at > now));
            let asked = asked.each_ref().map(ones);
            out += &format!(
                " {who:?} has {:?} {asked:?} late {late} {:?} {round} {here} {far:?} {waits:?} {} {}",
                ones(has),
                ones(broken),
                moods.min(&2),
                mood.is_some_and(|at| now.duration_since(at) <= Duration::from_secs(1)),
            );
        }
        out
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Keeps {
    /// The same, but for which transfer it is.
    pub fn words(&self) -> String {
        let Self {
            id: _,
            shown: _,
            own: _,
            sender: _,
            has: _,
            metered: _,
            // Never enough to matter.
            given: _,
            size: _,
            others,
            files,
            until,
            held,
        } = self;
        let left = until.saturating_duration_since(Instant::now());
        let there = files.iter().map(|f| f.at.is_some());
        format!(
            " keeps {:?} {:?} {:?} held {held}",
            there.collect::<Vec<_>>(),
            left.as_secs() / 3600,
            std::collections::BTreeSet::from_iter(others),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{engine::paths::Speed, manifest::FileEntry};

    /// Each piece is one's own for exactly one of them, and the next in turn for
    /// at most one, who in the long run get as much of it as the others.
    #[test]
    fn everyone_begins_with_something_else() {
        for of in 1..=12u32 {
            let mut first = vec![0; of as usize];
            for piece in 0..of as u64 * of as u64 * 3 {
                let ranks: Vec<_> = (0..of).map(|nth| rank(piece, (nth, of))).collect();
                let all = |r| ranks.iter().filter(|x| **x == r).count();
                assert!(all(0) == 1 && all(1) <= 1, "{piece} of {of}: {ranks:?}");
                first[ranks.iter().position(|r| *r == 0).unwrap()] += 1;
            }
            assert!(first.iter().all(|n| *n == first[0]), "{first:?}");
        }
    }

    /// Eight others who have a bit here and there of a large file, and each time
    /// something comes from one of them.
    #[test]
    fn what_comes_costs_little_however_many_there_are() {
        const SIZE: u32 = manifest::MIN_CHUNK_SIZE;
        const COUNT: u64 = 200_000;
        let (dir, me) = (tempfile::tempdir().unwrap(), Identity::generate());
        let all: Vec<_> = (0..10).map(|n| PeerId([n; 32])).collect();
        let hash = |i: u64| manifest::chunk_hash(&i.to_le_bytes());
        let chunks: Vec<_> = (0..COUNT).map(|i| (SIZE, hash(i))).collect();
        let size = COUNT * SIZE as u64;
        let mut m = Manifest::new(&me, PROTOCOL_VERSION_CUTS, Some(all[0]), SIZE, None);
        m.share = Some(Share {
            id: TransferId([9; 16]),
            with: all.clone(),
        });
        m.files.push(FileEntry {
            path: "large".into(),
            size,
            root: manifest::root(PROTOCOL_VERSION_CUTS, SIZE, size, &chunks),
            mode: None,
            mtime: None,
            mime: None,
        });
        let signed = m.sign(&me).unwrap();
        let mut t = Transfer::new(TransferRecord::incoming(&m), m, signed, &Arc::default());
        t.take(vec![0], (dir.path().into(), true));
        t.files[0].as_mut().unwrap().bitmap = Bitmap::new(COUNT);
        t.chunks[0] = Some(Arc::new(Chunks::new(chunks)));
        let others = &all[1..9];
        let s = t.swarm.as_mut().unwrap();
        for (n, who) in (0..).zip(others) {
            let ranges = (0..COUNT / 100).map(|i| ChunkRange {
                start: i * 100 + n,
                count: 1,
            });
            let o = s.others.entry(*who).or_default();
            o.here = true;
            note(&mut o.has, &s.base, &Vec::from_iter(ranges));
        }
        let cfg = NodeConfig::new(dir.path(), dir.path());
        let mut lanes: Vec<_> = (0..8)
            .map(|n| Lane::new(n, &Speed::default(), Instant::now(), 0, 0))
            .collect();
        for l in &mut lanes {
            (l.rate, l.recent) = (Some(1e6), 512e3);
        }
        let (mut looked, mut came) = (0, 0);
        for nth in 0..=800 {
            let asks = t.asks(Instant::now());
            let some = lanes.iter_mut().zip(others);
            for (l, who) in some.filter(|(_, who)| asks.contains(who)) {
                let one = std::slice::from_mut(l);
                let whom = (Some(who), false);
                t.pump(&cfg, one, None, &mut usize::MAX.clone(), &mut 0, whom);
                looked += t.looked;
            }
            let sess = nth % 8;
            let next = t.inflight.iter().find(|(_, c)| c.sess == sess);
            let next = next.map(|(at, _)| *at);
            if let Some(at) = next {
                t.inflight.remove(&at);
                t.files[0].as_mut().unwrap().bitmap.set(at.1);
                lanes[sess as usize].remove(SIZE as u64);
                came += 1;
            }
        }
        assert!(came > 700 && looked < 5_000_000, "{looked} for {came}");
    }

    /// Whatever someone says they have: no more is taken from it than that, and
    /// what's news covers all that wasn't there before.
    #[test]
    fn only_what_is_new_is_noted() {
        let range = |(start, count)| ChunkRange { start, count };
        let odd = [(4, u32::MAX), (5, 1), (u64::MAX, 1), (u64::MAX, u32::MAX)];
        let some = (0..5).flat_map(|at| (0..4).map(move |n| (at, n)));
        let some: Vec<_> = some.chain(odd).map(range).collect();
        for had in 0..32u32 {
            for (a, b) in some.iter().flat_map(|a| some.iter().map(move |b| (a, b))) {
                let mut all = Marks::new(5);
                (0..5).filter(|i| had >> i & 1 == 1).for_each(|i| {
                    all.set_range(i, i + 1);
                });
                let before = all.clone();
                let news = note(&mut all, &[0, 2, 5], &[a.clone(), b.clone()]);
                let within = |r: &ChunkRange, i| r.start <= i && i - r.start < r.count as u64;
                let sorted = b.start >= a.start.saturating_add(a.count.into());
                for i in 0..5 {
                    let said = within(a, i) || sorted && within(b, i);
                    assert_eq!(all.get(i), before.get(i) || said, "{a:?} {b:?} {i}");
                    let is_new = news.iter().any(|(from, to)| (*from..*to).contains(&i));
                    assert!(is_new || all.get(i) == before.get(i), "{a:?} {b:?} {i}");
                }
                assert!(news.iter().all(|(from, _)| !before.get(*from)));
                assert!(news.iter().all(|(from, to)| from < to && *to <= 5));
            }
        }
    }

    /// What one has gets to everyone over the connections each makes by itself.
    #[test]
    fn everyone_is_reached() {
        for n in 2..=200 {
            let near = |at| near(at, n);
            let (mut there, mut steps) = (HashSet::from([0]), 0);
            while there.len() < n {
                let next: Vec<_> = there.iter().flat_map(|p| near(*p)).collect();
                there.extend(next);
                steps += 1;
                assert!(steps <= 4 + n / 16, "{n}: {} after {steps}", there.len());
            }
            assert!((0..n).all(|p| near(p).len() <= NEAR && !near(p).contains(&p)));
        }
    }
}
