//! Several people who are sent the same files pass on to each other what they have, if all of them
//! have agreed to that. The sender then sends each piece only once or so, however many they are.
//!
//! To each it stays a transfer from the sender: only they say what a piece has to be, and that's
//! checked, whoever it came from. Nobody depends on the others either: what one of them has and
//! doesn't send is asked of someone else, in the end of the sender. While the sender is away they
//! can go on with all that they were told of before.
//!
//! Each begins with other parts of it (see [`rank`]), says what it has as it comes, and asks the
//! sender only for what none of those it's connected to has.

#[cfg(kani)]
use super::small::HashMap as Others;
use super::{
    asked::Asked,
    deal::Transfer,
    get::{Few, Get, Got, Key},
    give::Served,
    line::Wrote,
    list::{Entry, List},
    paths::Lane,
    pieces::Pieces,
    ranges::Ranges,
    rules::{End, Waits},
    take::{place_of, InFlight},
    *,
};
use crate::{
    store::Record,
    wire::{At, Sharing, MAX_RANGES},
};
#[cfg(not(kani))]
use std::collections::HashMap as Others;
use std::{io, ops::Range};

/// Each asks for such parts of the tape before others: large ones, but many of them.
const PARTS: u64 = 256;
const SMALL: u64 = if cfg!(test) { 16 << 10 } else { 64 << 10 };
const LARGE: u64 = 1 << 20;
/// To how many of the others a device connects by itself. Each has others, so everything gets to
/// everyone.
const NEAR: usize = 8;
/// How long someone isn't asked for anything after the first time that nothing came. Each time it's
/// twice as long.
const REST: Duration = Duration::from_secs(10);
/// How long the others wait for what someone has asked for already, or twice that. And how often it
/// may take longer until nobody waits for them any more.
const SOON: Duration = Duration::from_secs(5);
const LATE: u32 = 3;
/// How long what's all here is kept for the others if nobody says that they have it too.
const KEEP: Duration = Duration::from_secs(24 * 3600);
/// How long nobody looks again for something to ask someone for, unless they have more.
const DRY: Duration = Duration::from_secs(1);
/// How much later than it should something may come.
const PATIENCE: Duration = Duration::from_secs(2);
/// How often someone may leave, begin anew or take back what they said. Nobody does so that often,
/// but who wants to keep this device busy.
const MOODS: u32 = 1000;
/// How often one of the others can have all of it from here, and how much more: what's on its way
/// when a connection ends comes again.
const TIMES: u64 = 3;
const SPARE: u64 = 16 << 20;
/// So many places are looked at for something to ask for, before it goes on the next time.
const LOOKS: usize = 4096;

/// The others who are sent the same as in one transfer.
pub(super) struct Swarm {
    /// What it's called among them.
    pub id: TransferId,
    me: PeerId,
    /// In order, with this device but without the sender.
    with: Vec<PeerId>,
    /// How large the parts are.
    part: u64,
    /// Which of so many this device is, as the sender said last. For the sender: what it said to
    /// this one.
    turn: Option<(u32, u32)>,
    /// Those to connect to, of those who take part, as the sender said.
    near: Vec<PeerId>,
    /// What to ask the sender for.
    far: Far,
    others: Others<PeerId, Other>,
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

/// How far looking for what to ask someone for got: in which round (see [`Choice`]), and from which
/// piece on.
#[derive(Clone, Copy, Default)]
struct Far {
    round: u8,
    from: Key,
}

#[derive(Default)]
struct Other {
    has: Ranges,
    /// What they've asked someone for and don't have yet: lately, and before that.
    soon: [Ranges; 2],
    /// Some that didn't come. Nobody waits for this one to get them once more.
    broken: Ranges,
    /// They want to know what comes.
    here: bool,
    far: Far,
    /// There was nothing to ask them for: when to look again.
    dry: Option<Instant>,
    /// Until when they aren't asked because nothing came.
    rest: Option<Instant>,
    /// When something came last.
    came: Option<Instant>,
    past: Past,
}

/// What someone is remembered for, also if they leave and come back.
#[derive(Clone, Copy, Default)]
struct Past {
    /// How often what they asked for didn't come soon.
    late: u32,
    /// How often nothing came of what they were asked for.
    fails: u32,
    /// How often they left, began anew or took back what they said, and when last.
    moods: u32,
    mood: Option<Instant>,
    /// How many bytes went to them.
    given: u64,
}

impl Other {
    /// Whether it's still likely that they mean it. One reason can be told many times at once.
    fn may(&mut self) -> bool {
        let past = &mut self.past;
        if (past.mood).is_none_or(|at| at.elapsed() > Duration::from_secs(1)) {
            past.mood = Some(Instant::now());
            past.moods += 1;
        }
        past.moods <= MOODS
    }

    /// They have these.
    fn has(&mut self, new: Range<u64>) {
        self.soon.iter_mut().for_each(|s| s.unnote(new.clone()));
        self.has.note(new);
    }

    /// They've just asked someone for these. That's never more than a few, unless they're lying.
    fn asked(&mut self, these: impl Iterator<Item = Range<u64>>) {
        let new = these.flat_map(|r| self.has.missing(r)).take(LOOKS);
        let new = new.flat_map(|r| self.broken.missing(r)).take(LOOKS);
        new.for_each(|r| self.soon[0].note(r));
    }

    /// What they asked for should be there by now.
    fn looks(&mut self) {
        let [lately, before] = std::mem::take(&mut self.soon);
        self.soon[1] = lately;
        // Who says that without end isn't believed any more.
        let late = &mut self.past.late;
        *late = match before.is_empty() {
            false => (*late + 1).min(2 * LATE),
            true => late.saturating_sub(1),
        };
        self.breaks(before);
    }

    /// Whether to wait for what they've asked for. Nobody has to break that many promises.
    fn is_believed(&self) -> bool {
        self.past.late < LATE && !self.broken.is_full()
    }

    /// What they asked for doesn't come.
    fn breaks(&mut self, these: Ranges) {
        for r in these.iter() {
            self.soon.iter_mut().for_each(|s| s.unnote(r.clone()));
            // Once that's too much, it stays so.
            if !self.broken.is_full() {
                self.broken.insert(r);
            }
        }
    }

    fn is_there(&self, now: Instant) -> bool {
        self.has.count() > 0 && self.rest.is_none_or(|at| at <= now)
    }

    fn is_dry(&self, now: Instant) -> bool {
        self.dry.is_some_and(|at| at > now)
    }

    fn looks_anew(&mut self) {
        (self.dry, self.far) = Default::default();
    }
}

/// What someone says who takes part in this, so that nobody else hears what it's called, and could
/// ask for it: only those who were sent it too know that.
pub(super) fn greeting(id: &TransferId, from: &PeerId, to: &PeerId) -> TransferId {
    let mut h = blake3::Hasher::new_derive_key("fileshare v2 share here");
    h.update(&id.0).update(&from.0).update(&to.0);
    TransferId(h.finalize().as_bytes()[..16].try_into().unwrap())
}

/// What it's called among those who are sent this list of files together. If it isn't quite the same
/// for one of them, they have nothing to do with the others.
pub(super) fn name(share: &Share, list: &Path) -> io::Result<TransferId> {
    let mut h = blake3::Hasher::new_derive_key("fileshare v2 shared list");
    h.update(&share.id.0).update_reader(File::open(list)?)?;
    Ok(TransferId(
        h.finalize().as_bytes()[..16].try_into().unwrap(),
    ))
}

/// Which of `n` in a row the one `at` this place connects to: if there are many, some on both sides,
/// each further away than the last.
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

/// When it's this one's turn to be asked for: first those that are all one's own, then a share of
/// what the others have left. The last ones are anyone's.
fn rank(part: u64, (nth, of): (u32, u32)) -> u8 {
    let (nth, of) = (u64::from(nth), u64::from(of.max(1)));
    match part {
        p if p % of == nth => 0,
        p if p / of % of == nth => 1,
        _ => 2,
    }
}

/// The last round for the sender, and for the others.
const LAST: [u8; 2] = [5, 3];

/// What to ask the sender for in this round, or one of the others. First that it gets to everyone who
/// takes part, sent once by those who have it: each asks for other parts, and nobody for what someone
/// else has asked for, and will have `soon`. Then that nobody waits: the sender is asked for what
/// others `have` only once there's nothing else to ask it for.
struct Choice<'a> {
    /// What they have, if it's one of the others.
    has: Option<&'a Ranges>,
    round: u8,
    part: u64,
    turn: (u32, u32),
    have: Vec<&'a Ranges>,
    soon: Vec<&'a Ranges>,
}

impl Choice<'_> {
    /// Where to look on from this byte: it can be asked for if that's here.
    fn next(&self, mut at: u64) -> Option<u64> {
        let any = self.has.is_some() && self.round == LAST[1];
        if let Some(has) = self.has {
            at = has.next(at)?.start;
        }
        while !any && rank(at / self.part, self.turn) > self.round % 3 {
            at = (at / self.part + 1) * self.part;
        }
        let have = self.has.is_none() && self.round < 3;
        let have = self.have.iter().filter(|_| have);
        let soon = self.soon.iter().filter(|_| !any);
        Some(have.chain(soon).fold(at, |at, set| set.next_missing(at)))
    }

    /// Some of what's to be got, from where this got to. Whether that's all there is.
    fn some<H: Ord + Copy>(
        &self,
        pieces: &Pieces<H>,
        from: &mut Key,
        count: usize,
        bytes: u64,
    ) -> (Few<At>, bool) {
        let (mut out, mut sum) = (Few::default(), 0);
        for _ in 0..LOOKS {
            if out.len() >= count || sum >= bytes {
                break;
            }
            let Some(((first, _), (at, len))) = pieces.todo(*from).next() else {
                return (out, true);
            };
            let whole = at..at + u64::from(len);
            *from = match self.next(at) {
                None => (first + 1, 0),
                Some(on) if on > at => (first, on),
                Some(_) => {
                    if self.has.is_none_or(|has| has.has_all(whole)) {
                        out.push((at, len));
                        sum += u64::from(len);
                    }
                    (first, at + 1)
                }
            };
        }
        (out, false)
    }
}

/// As much as fits into a message each.
fn split(all: impl Iterator<Item = Range<u64>>) -> Vec<Vec<Range<u64>>> {
    let all: Vec<_> = all.collect();
    all.chunks(MAX_RANGES).map(Vec::from).collect()
}

impl Swarm {
    pub fn new(rec: &Record, me: PeerId) -> Option<Box<Self>> {
        let (id, share) = (rec.common?, rec.share.as_ref()?);
        let mut with = share.with.clone();
        with.push(me);
        with.retain(|p| *p != rec.peer || rec.deal.sends);
        with.sort_unstable();
        with.dedup();
        Some(Box::new(Self {
            id,
            me,
            with,
            part: (rec.bytes / PARTS).clamp(SMALL, LARGE),
            turn: None,
            near: Vec::new(),
            far: Far::default(),
            others: Others::new(),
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

    /// Those to connect to. The sender knows who's there: if they're away, it may be others too.
    fn near(&self, alone: bool) -> Vec<PeerId> {
        let some = self.with.binary_search(&self.me).ok();
        let some = some.filter(|_| alone || self.near.is_empty());
        let some = some.map_or(Vec::new(), |at| near(at, self.with.len()));
        let some = some.into_iter().map(|n| self.with[n]);
        self.near.iter().copied().chain(some).collect()
    }

    fn choice(&self, who: &PeerId, now: Instant) -> Choice<'_> {
        let other = self.others.get(who);
        let there = self.others.values().filter(|o| o.is_there(now));
        let soon = self.others.values().filter(|o| o.is_believed());
        let soon = soon.flat_map(|o| &o.soon).filter(|s| !s.is_empty());
        Choice {
            has: other.map(|o| &o.has),
            round: other.map_or(self.far, |o| o.far).round,
            part: self.part,
            turn: self.turn(),
            have: there.map(|o| &o.has).collect(),
            soon: soon.collect(),
        }
    }

    /// What to ask someone for next, the sender or one of the others, and whether nothing is left to
    /// ask them for. `more`: of what the sender has, not all is known yet.
    pub fn wants(
        &mut self,
        who: &PeerId,
        get: &mut Get,
        (count, bytes): (usize, u64),
        more: bool,
        now: Instant,
    ) -> (Few<At>, bool) {
        if let Some((again, new)) = get.pieces.again.take() {
            let others = self.others.values_mut().map(|o| {
                o.dry = None;
                &mut o.far
            });
            for far in others.chain([&mut self.far]) {
                far.from = far.from.min(again);
                if new {
                    far.round = 0;
                }
            }
        }
        if count == 0 || bytes == 0 {
            return (Few::default(), false);
        }
        loop {
            let mut far = self.others.get(who).map_or(self.far, |o| o.far);
            let (some, all) = self
                .choice(who, now)
                .some(&get.pieces, &mut far.from, count, bytes);
            let other = self.others.get_mut(who);
            let last = far.round == LAST[usize::from(other.is_some())];
            let next = some.is_empty() && all && !last && (other.is_some() || !more);
            if next {
                far = Far {
                    round: far.round + 1,
                    from: Key::default(),
                };
            }
            let none = all && some.is_empty();
            if none && last {
                // Others may have asked for it, and never get it.
                far.from = Key::default();
            }
            match other {
                Some(o) if none && last => {
                    o.looks_anew();
                    o.dry = Some(now + DRY);
                }
                Some(o) => o.far = far,
                None => self.far = far,
            }
            if !next {
                return (some, none);
            }
        }
    }

    /// Those from this one on weren't asked for after all.
    pub fn not_from(&mut self, who: &PeerId, from: Key) {
        match self.others.get_mut(who) {
            Some(o) => o.far.from = from,
            None => self.far.from = from,
        }
    }

    /// What someone asked for should be there by now.
    fn look(&mut self, now: Instant) {
        if now.duration_since(self.looked) < SOON {
            return;
        }
        self.looked = now;
        for o in self.others.values_mut() {
            o.looks();
        }
    }

    /// Something that was on its way has to be asked for again.
    fn lost_some(&mut self) {
        self.others.values_mut().for_each(|o| o.dry = None);
    }

    /// Nobody asks anyone for it any more.
    pub fn over(&mut self) {
        (self.others, self.near) = Default::default();
    }
}

/// What's all here of a transfer that's over, for the others.
pub(super) struct Keeps {
    /// Which one it is, here and to the sender.
    own: TransferId,
    sender: PeerId,
    /// All who were sent it.
    with: Vec<PeerId>,
    list: List,
    got: Got,
    dest: PathBuf,
    has: Ranges,
    /// Those of the others who are there.
    others: HashSet<PeerId>,
    /// How many bytes went to each.
    given: HashMap<PeerId, u64>,
    until: Instant,
    /// Also over a metered connection. If not: whether it waits for another.
    metered: bool,
    held: bool,
}

impl Keeps {
    pub fn others(&self) -> impl Iterator<Item = &PeerId> {
        self.others.iter()
    }
}

/// Where one of the others can have something from.
enum Of<'a> {
    Kept(&'a Keeps),
    Going(&'a Transfer),
}

/// Where a piece may be, and from which byte on. Of a file that has its place, what it has to be.
type Places = Vec<(PathBuf, u64, Option<Entry>)>;

impl Of<'_> {
    fn own(&self) -> TransferId {
        match self {
            Self::Kept(k) => k.own,
            Self::Going(t) => t.rec.id,
        }
    }

    /// Whether they've been given all of it several times.
    fn had_enough(&self, who: &PeerId) -> bool {
        let (given, size) = match self {
            Self::Kept(k) => (k.given.get(who).copied(), k.list.bytes()),
            Self::Going(t) => {
                let o = t.swarm.as_ref().and_then(|s| s.others.get(who));
                (o.map(|o| o.past.given), t.rec.bytes)
            }
        };
        given.unwrap_or(0) > size.saturating_mul(TIMES) + SPARE
    }

    /// If it's here.
    fn places(&self, (at, len): At) -> Option<Places> {
        let (has, list, got, dest) = match self {
            Self::Kept(k) => (&k.has, &k.list, &k.got, Some(&k.dest)),
            Self::Going(t) => (
                &t.get.here,
                t.list.as_ref()?,
                &t.get.got,
                t.rec.dest.as_ref(),
            ),
        };
        let bytes = at..at.checked_add(len.into())?;
        let of = list.at(at).ok().filter(|_| has.has_all(bytes.clone()))?;
        let from = at - of.start;
        if bytes.end > of.bytes().end {
            return None;
        }
        if got.placed.has(of.index) {
            return Some(vec![(place_of(dest?, got, &of)?, from, Some(of.entry))]);
        }
        let Self::Going(t) = self else { return None };
        // It may be on its way there.
        let here = t.staging_dir()?.join(staged::part_name(of.index));
        let there = got.moving.get(&of.index).map(|at| at.0.clone());
        let all = [here].into_iter().chain(there);
        Some(all.map(|path| (path, from, None)).collect())
    }
}

fn read(places: &Places, len: u32) -> Option<Vec<u8>> {
    let read = |(path, from, is): &(PathBuf, u64, Option<Entry>)| {
        #[cfg(all(test, target_os = "linux"))]
        disk::answers(path);
        let file = manifest::open(path)?;
        if let Some(is) = is {
            // Someone may have changed it since.
            if !walk::is_same(&file.metadata()?, is) {
                return Err(io::ErrorKind::NotFound.into());
            }
        }
        let mut buf = vec![0; len as usize];
        fsio::read_at(&file, &mut buf, *from)?;
        meter().add(Io::DiskRead, buf.len());
        Ok::<_, io::Error>(buf)
    };
    places.iter().find_map(|place| read(place).ok())
}

impl Transfer {
    /// It's about the others too, if there are any.
    pub fn meets(&mut self, me: PeerId) {
        self.swarm = Swarm::new(&self.rec, me);
    }

    /// What its user is told about the others.
    pub(super) fn sent_together(&self) -> Option<Shared> {
        let share = self.rec.share.as_ref()?;
        let shared = Shared {
            id: share.id,
            others: 0,
            here: 0,
        };
        Some(match self.swarm.as_ref().filter(|_| !self.sends()) {
            None => shared,
            Some(s) => Shared {
                others: s.with.len().saturating_sub(1) as u32,
                here: if self.is_open() { s.told } else { 0 },
                ..shared
            },
        })
    }

    /// Whether the others can have what's here.
    fn shares(&self) -> bool {
        let waits = [Waits::PAUSED, Waits::METERED, Waits::PLACE];
        let waits = waits.iter().any(|w| self.rec.deal.mine.waits.has(*w));
        self.swarm.is_some() && self.takes() && !waits
    }

    /// Nothing comes from them for now.
    pub fn brings_nothing(&mut self, who: &PeerId, sessions: &[Sess]) {
        self.nothing_comes(|on| sessions.iter().any(|s| s.id == on));
        let Some(s) = &mut self.swarm else { return };
        s.lost_some();
        if let Some(o) = s.others.get_mut(who) {
            o.rest = Some(Instant::now() + REST * (1 << o.past.fails.min(8)));
            o.past.fails += 1;
        }
    }

    /// They're gone, or don't take part any more. `wrong`: they never do again.
    pub fn leaves(&mut self, who: &PeerId, wrong: bool) {
        let Some(s) = &mut self.swarm else { return };
        s.lost_some();
        if wrong {
            s.with.retain(|p| p != who);
            s.others.remove(who);
        } else if let Some(o) = s.others.get_mut(who) {
            let soon = std::mem::take(&mut o.soon);
            soon.into_iter().for_each(|these| o.breaks(these));
            *o = Other {
                broken: std::mem::take(&mut o.broken),
                past: o.past,
                ..Default::default()
            };
        }
    }

    /// They don't have these any more, as they say on this session.
    pub fn they_lost(&mut self, who: &PeerId, sess: u64, what: &[At]) {
        what.iter().for_each(|(at, _)| self.comes_not(sess, *at));
        let Some(s) = &mut self.swarm else { return };
        s.lost_some();
        if let Some(o) = s.others.get_mut(who) {
            for (at, len) in what {
                o.has.remove(*at..at.saturating_add(u64::from(*len)));
            }
            // Some say again and again that they have it.
            if o.past.moods > 1 {
                o.rest = Some(Instant::now() + REST);
            }
        }
    }

    /// Something that was asked of them came, and was right.
    pub fn thanks(&mut self, who: &PeerId) {
        let o = self.swarm.as_mut().and_then(|s| s.others.get_mut(who));
        if let Some(o) = o {
            o.past.fails = 0;
            o.came = Some(Instant::now());
        }
    }

    /// Whom to ask for something besides the sender.
    pub fn asks_others(&self, now: Instant) -> Vec<PeerId> {
        let s = self.swarm.iter().flat_map(|s| &s.others);
        let some = s.filter(|(_, o)| o.is_there(now) && !o.is_dry(now));
        some.map(|(p, _)| *p).collect()
    }

    /// The others needn't ask for what was just asked for.
    pub fn tells_asked(&self, asks: &[(usize, Msg)], say: impl Fn(&PeerId, Msg)) {
        let Some(s) = &self.swarm else { return };
        let mut who = s.others.iter().filter(|(_, o)| o.here).peekable();
        if who.peek().is_none() {
            return;
        }
        let all = asks.iter().filter_map(|(_, m)| match m {
            Msg::Get { what, .. } => Some(what),
            _ => None,
        });
        let all = all.flatten().map(|(at, len)| *at..*at + u64::from(*len));
        let all = split(Ranges::from_iter(all).iter());
        for (p, _) in who {
            for ranges in all.clone() {
                let what = Sharing::Asked { ranges };
                say(p, Msg::Shares { id: s.id, what });
            }
        }
    }

    /// Pieces that come from someone else, but later than they would from here.
    pub fn late(&self, lanes: &[Lane], of: &PeerId, now: Instant) -> Vec<At> {
        let Some(s) = &self.swarm else {
            return Vec::new();
        };
        let other = s.others.get(of);
        let may = |at: u64, len: u64| match other {
            Some(o) => o.has.has_all(at..at + len),
            None => s.far.round == LAST[0],
        };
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
        let all = self.inflight.iter();
        let all = all.filter(|(at, c)| theirs(c) && may(**at, c.len) && late(c));
        let mut all: Vec<_> = all.map(|(at, c)| (*at, c.len as u32)).collect();
        all.sort_unstable();
        all
    }

    /// Whoever was asked for it is asked for nothing else for a while: it would only wait behind that,
    /// and so would what they ask for themselves.
    pub fn too_slow(&mut self, at: u64, now: Instant) {
        let who = self.inflight.get(&at).map(|c| c.who);
        let o = who.and_then(|who| self.swarm.as_mut()?.others.get_mut(&who));
        if let Some(o) = o {
            o.rest = Some(now + REST);
        }
    }

    /// They may never answer, or only now and then with a bit of it.
    fn keep_us_waiting(&self, now: Instant, timeout: Duration) -> HashSet<PeerId> {
        let Some(s) = &self.swarm else {
            return HashSet::new();
        };
        let late = |c: &&InFlight| {
            let long = timeout.max((c.due - c.at) * 3);
            let came = s.others.get(&c.who).map(|o| o.came);
            let since = came.map(|came| came.map_or(c.at, |came| came.max(c.at)));
            since.is_some_and(|since| now.duration_since(since) > long)
        };
        let late = self.inflight.values().filter(late);
        late.map(|c| c.who).collect()
    }
}

impl State {
    /// What one of the others has. Whether that's something to ask them for now: with enough on its
    /// way that can wait.
    fn others_have(&mut self, own: &TransferId, ctx: &SessCtx, new: Vec<Range<u64>>) -> bool {
        let Some(t) = self.transfers.get_mut(own).filter(|t| t.takes()) else {
            return false;
        };
        let end = t.rec.bytes;
        let idle = t.inflight.values().all(|c| c.sess != ctx.sid);
        let Some(s) = t.swarm.as_mut() else {
            return false;
        };
        let o = s.others.entry(ctx.peer).or_default();
        let mut wanted = false;
        for r in new {
            let r = r.start..r.end.min(end);
            let next = |rank: u8| t.get.pieces.todo((rank, r.start)).next();
            let todo = |rank: u8| next(rank).is_some_and(|(key, _)| key < (rank, r.end));
            wanted |= (0..3).any(todo);
            o.has(r);
        }
        if wanted {
            o.looks_anew();
        }
        idle && wanted
    }

    /// One of the others changed their mind. Whether that's still taken.
    fn may(&mut self, own: &TransferId, who: &PeerId) -> bool {
        let s = self.transfers.get_mut(own).and_then(|t| t.swarm.as_mut());
        s.is_none_or(|s| s.others.entry(*who).or_default().may())
    }

    /// So much went to one of the others.
    fn gave_to(&mut self, own: &TransferId, id: &TransferId, who: &PeerId, bytes: u64) {
        if let Some(k) = self.keeps.get_mut(id) {
            *k.given.entry(*who).or_default() += bytes;
        }
        let s = self.transfers.get_mut(own).and_then(|t| t.swarm.as_mut());
        if let Some(s) = s {
            s.given += bytes;
            // Also of one who never said that they're there.
            s.others.entry(*who).or_default().past.given += bytes;
        }
    }

    fn others_asked(&mut self, own: &TransferId, who: &PeerId, these: Vec<Range<u64>>) {
        let Some(t) = self.transfers.get_mut(own).filter(|t| t.takes()) else {
            return;
        };
        let end = t.rec.bytes;
        let o = t.swarm.as_mut().and_then(|s| s.others.get_mut(who));
        if let Some(o) = o {
            o.asked(these.into_iter().map(|r| r.start..r.end.min(end)));
        }
    }

    /// It's all here: from now on it's only for the others.
    fn keep_for_others(&mut self, own: &TransferId, store: &FsStore) {
        let Some(t) = self.transfers.get_mut(own) else {
            return;
        };
        let keeps = t.swarm.as_mut().filter(|s| s.with.len() > 1);
        let Some((s, dest)) = keeps.zip(t.rec.dest.clone()) else {
            return;
        };
        let list = match List::open(store.list(own), Some(t.rec.files)) {
            Ok(list) => list,
            Err(e) => return tracing::warn!("{own} isn't passed on: {e}"),
        };
        let placed = t.get.got.placed.iter();
        let has: Ranges = placed.filter_map(|files| list.span(files).ok()).collect();
        // They needn't know that anything changed.
        let here = std::mem::replace(&mut s.here, false);
        let others = s.others.iter().filter(|(_, o)| o.here && here);
        let others: HashSet<_> = others.map(|(p, _)| *p).collect();
        let (id, last) = (s.id, split(t.news.iter()));
        let keeps = Keeps {
            own: *own,
            sender: t.rec.peer,
            with: s.with.clone(),
            list,
            got: t.get.got.clone(),
            dest,
            has,
            others: others.clone(),
            given: s.others.iter().map(|(p, o)| (*p, o.past.given)).collect(),
            until: Instant::now() + KEEP,
            metered: t.rec.allow_metered,
            held: false,
        };
        self.keeps.insert(id, keeps);
        for p in others {
            for ranges in last.clone() {
                let what = Sharing::Has { ranges };
                self.say_to(&p, Msg::Shares { id, what });
            }
        }
    }

    pub(super) fn keep_no_more(&mut self, own: &TransferId) {
        self.keeps.retain(|_, k| k.own != *own);
    }

    fn say_to(&self, who: &PeerId, m: Msg) {
        let mut all = self.sessions(who).iter();
        if let Some(s) = all.find(|s| s.feats.said_hello()) {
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
    /// The transfer that `peer` may speak of with this id, as one of the others who are sent the
    /// same: both have agreed to that, with the sender.
    fn shared(&self, st: &State, peer: &PeerId, id: &TransferId) -> Option<TransferId> {
        let theirs = |t: &&Transfer| {
            let s = t.swarm.as_ref();
            s.is_some_and(|s| self.is_with(&s.with, &t.rec.peer, peer))
        };
        // The sender may have done it again.
        let going = |t: &&Transfer| (t.shares(), t.rec.created_at, t.rec.id);
        let all = st.transfers.shared(id).filter(theirs);
        all.max_by_key(going).map(|t| t.rec.id)
    }

    /// Whether `peer` is among those who `sender` sent it to, and all have agreed to that.
    fn is_with(&self, with: &[PeerId], sender: &PeerId, peer: &PeerId) -> bool {
        with.contains(peer) && self.agreed(sender, peer)
    }

    /// Which transfer `peer` means with this, and whether as one of the others.
    pub(super) fn meant(
        &self,
        st: &State,
        peer: &PeerId,
        id: &TransferId,
    ) -> Option<(TransferId, bool)> {
        match st.transfers.get(id) {
            Some(t) => (t.rec.peer == *peer).then_some((*id, false)),
            None => self.shared(st, peer, id).map(|own| (own, true)),
        }
    }

    /// Whether this device takes from `other` what `sender` sends, and gives.
    fn agreed(&self, sender: &PeerId, other: &PeerId) -> bool {
        let me = self.peer_id();
        *other != me && self.inner.policy.share(&[&me, sender, other])
    }

    /// What one of the others may ask for.
    fn of<'a>(&self, st: &'a State, peer: &PeerId, id: &TransferId) -> Option<Of<'a>> {
        if let Some(k) = st.keeps.get(id) {
            let may = !k.held && self.is_with(&k.with, &k.sender, peer);
            return may.then_some(Of::Kept(k));
        }
        let t = st.transfers.get(&self.shared(st, peer, id)?)?;
        t.shares().then_some(Of::Going(t))
    }

    /// Whether that's about something others are sent too, and they may ask for it now.
    pub(super) fn may_ask(&self, peer: &PeerId, id: &TransferId) -> bool {
        self.of(&self.inner.st.lock().unwrap(), peer, id).is_some()
    }

    /// Where these may be, if they may have them now. None if they've had enough.
    fn sought_by(
        &self,
        peer: &PeerId,
        id: &TransferId,
        all: Vec<At>,
    ) -> Option<Vec<(At, Option<Places>)>> {
        let st = self.inner.st.lock().unwrap();
        let of = self.of(&st, peer, id);
        if of.as_ref().is_some_and(|of| of.had_enough(peer)) {
            return None;
        }
        let places = |at: At| (at, of.as_ref().and_then(|of| of.places(at)));
        Some(all.into_iter().map(places).collect())
    }

    /// So many bytes go to one of the others, if they may still have them: of which transfer here.
    fn gives_to(&self, peer: &PeerId, id: &TransferId, bytes: u64) -> Option<TransferId> {
        let mut st = self.inner.st.lock().unwrap();
        let own = self.of(&st, peer, id)?.own();
        if bytes > 0 {
            st.gave_to(&own, id, peer, bytes);
        }
        Some(own)
    }

    /// The piece one of the others asked for, and maybe more with it.
    pub(super) fn passes_on(
        &self,
        peer: PeerId,
        id: TransferId,
        first: At,
        asked: &Asked,
    ) -> Served {
        let mut all = vec![first];
        all.extend(self.together(&peer, &id, first, asked));
        let Some(all) = self.sought_by(&peer, &id, all) else {
            // Not even that's said: they'd only ask again.
            return Served::default();
        };
        let read =
            waiting(|| fsio::as_it_waits(&all, |((_, len), places)| read(places.as_ref()?, *len)));
        let bytes: usize = read.iter().flatten().map(Vec::len).sum();
        // That may have ended while it was read.
        let own = self.gives_to(&peer, &id, bytes as u64);
        let mut it = give::Pieces::default();
        for ((at, _), read) in all.into_iter().zip(read) {
            it.comes(at, read.filter(|_| own.is_some()));
        }
        if it.what.is_empty() {
            return it.served(id, None);
        }
        if let Some(own) = own {
            let more = self.with(&own, Transfer::more);
            self.emit_progress(own, more.flatten());
        }
        let data = std::mem::take(&mut it.data);
        let packed = give::packed(data, self.inner.changers.get(ZSTD).is_some());
        it.served(id, Some(packed))
    }

    pub(super) fn on_shares(&self, ctx: &SessCtx, id: TransferId, what: Sharing) {
        let mut guard = self.inner.st.lock().unwrap();
        let st = &mut *guard;
        let (nth, of, near) = match what {
            Sharing::Turn { nth, of, near } => (nth, of, near),
            Sharing::Here { new } => return self.on_here(ctx, st, id, new),
            Sharing::Has { ranges } => {
                // What came from elsewhere they needn't wait for here.
                let has: Ranges = ranges.iter().cloned().collect();
                let theirs = st.sessions(&ctx.peer).iter();
                let theirs: Vec<_> = theirs.map(|s| s.asked.clone()).collect();
                let own = self.shared(st, &ctx.peer, &id);
                let new = own.filter(|own| st.others_have(own, ctx, ranges));
                drop(guard);
                theirs.iter().for_each(|asked| asked.not_these(&id, &has));
                return new.iter().for_each(|own| self.pump_of(own));
            }
            Sharing::Asked { ranges } => {
                if let Some(own) = self.shared(st, &ctx.peer, &id) {
                    st.others_asked(&own, &ctx.peer, ranges);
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
        let ours = |t: &&mut Transfer| t.rec.peer == ctx.peer && !t.sends();
        let t = st.transfers.get_mut(&id).filter(ours);
        if let Some(s) = t.and_then(|t| t.swarm.as_mut()) {
            if nth < of && s.turn.replace((nth, of)) != Some((nth, of)) {
                s.far = Far::default();
            }
            let theirs = near.into_iter().take(NEAR);
            s.near = theirs.filter(|p| s.with.contains(p)).collect();
        }
    }

    /// One of the others takes part, and asks what's here.
    fn on_here(&self, ctx: &SessCtx, st: &mut State, said: TransferId, new: bool) {
        let me = self.peer_id();
        let is = |id: &TransferId| greeting(id, &ctx.peer, &me) == said;
        if let Some((id, k)) = st.keeps.iter_mut().find(|(id, _)| is(id)) {
            if self.agreed(&k.sender, &ctx.peer) {
                k.others.insert(ctx.peer);
                let has = (!k.held).then(|| split(k.has.iter()));
                for ranges in has.into_iter().flatten() {
                    let (id, what) = (*id, Sharing::Has { ranges });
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
        let t = st.transfers.get_mut(&own).filter(|t| t.shares());
        let Some(t) = t else { return };
        for ranges in split(t.get.here.iter()) {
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

    /// They don't take part any more, or are gone. If they sent something else than what was asked
    /// for, for good.
    pub(super) fn gone(&self, st: &mut State, own: &TransferId, who: &PeerId, wrong: bool) {
        let theirs: Vec<_> = st.sessions(who).iter().map(|s| s.id).collect();
        let Some(t) = st.transfers.get_mut(own) else {
            return;
        };
        t.nothing_comes(|on| theirs.contains(&on));
        t.leaves(who, wrong);
    }

    /// Pieces of one of the others came, and were written if they were right.
    pub(super) fn others_gave(&self, own: &TransferId, who: &PeerId, all: &[Wrote]) {
        let mut st = self.inner.st.lock().unwrap();
        if all.iter().any(|(_, how)| how.is_none()) {
            // The sender has nothing to do with it.
            self.gone(&mut st, own, who, true);
        } else if let Some(t) = st.transfers.get_mut(own).filter(|_| !all.is_empty()) {
            t.thanks(who);
        }
    }

    /// They don't have these any more.
    pub(super) fn others_lost(&self, own: &TransferId, ctx: &SessCtx, what: &[At]) {
        let mut st = self.inner.st.lock().unwrap();
        if !st.may(own, &ctx.peer) {
            return self.gone(&mut st, own, &ctx.peer, true);
        }
        let Some(t) = st.transfers.get_mut(own) else {
            return;
        };
        t.they_lost(&ctx.peer, ctx.sid, what);
    }

    /// Someone new is there.
    pub(super) fn share_with(&self, st: &mut State, ctx: &SessCtx) {
        let mut say = Vec::new();
        for t in st.transfers.going_mut() {
            let (sends, peer) = (t.sends(), t.rec.peer);
            let Some(s) = &mut t.swarm else { continue };
            if sends && peer == ctx.peer {
                // They may not have heard it.
                s.turn = None;
            } else if s.here && s.with.contains(&ctx.peer) && self.agreed(&peer, &ctx.peer) {
                let id = greeting(&s.id, &self.peer_id(), &ctx.peer);
                let what = Sharing::Here { new: false };
                say.push(Msg::Shares { id, what });
            }
        }
        say.into_iter().for_each(|m| ctx.ctl.send(m));
    }

    /// One that others are sent too is over.
    pub(super) fn shares_over(&self, st: &mut State, own: &TransferId) {
        let Some(t) = st.transfers.get(own) else {
            return;
        };
        let (sends, how, common) = (t.sends(), t.rec.deal.end(), t.rec.common);
        if !sends && how == Some(End::Complete) {
            return st.keep_for_others(own, &self.inner.store);
        }
        let Some(common) = common.filter(|_| sends) else {
            return;
        };
        // Once nobody needs any of it, those who kept it needn't.
        let same = |t: &&Transfer| t.sends() && t.rec.common == Some(common);
        let same: Vec<_> = st.transfers.values().filter(same).collect();
        if same.iter().all(|t| !t.is_open()) {
            self.inner.known.lock().unwrap().forget(&common);
            for t in same {
                let (id, near) = (t.rec.id, Vec::new());
                let what = Sharing::Turn {
                    nth: 0,
                    of: 0,
                    near,
                };
                st.say_to(&t.rec.peer, Msg::Shares { id, what });
            }
        }
    }

    /// Every now and then: say what's new to the others, and to those this device sends to who is
    /// the how manieth. Whom to connect to, and which transfers more or fewer of them have a part in.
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
            let has = |ranges| Sharing::Has { ranges };
            let what: Vec<_> = match held {
                true => vec![Sharing::Gone],
                false => split(k.has.iter()).into_iter().map(has).collect(),
            };
            for p in &k.others {
                let all = what.iter().cloned();
                say.extend(all.map(|what| (*p, Msg::Shares { id: *id, what })));
            }
        }
        // Who takes part, and which transfer it is to them.
        let mut sends: HashMap<TransferId, Vec<(PeerId, TransferId)>> = HashMap::new();
        for t in st.transfers.going_mut() {
            let (peer, own, shares) = (t.rec.peer, t.rec.id, t.shares());
            let theirs = |p: &PeerId| st.sessions.get(p).map_or(&[][..], |s| s);
            if t.sends() {
                let there = theirs(&peer).iter().any(|s| s.feats.said_hello());
                let takes = t.rec.deal.theirs.says == rules::Says::Takes;
                if let Some(s) = t.swarm.as_ref().filter(|_| takes && there && t.is_moving()) {
                    sends.entry(s.id).or_default().push((peer, own));
                }
                continue;
            }
            for who in t.keep_us_waiting(now, self.inner.cfg.request_timeout) {
                t.brings_nothing(&who, theirs(&who));
            }
            let Some(s) = t.swarm.as_mut() else { continue };
            let agreed = |p: &&PeerId| self.agreed(&peer, p);
            if shares {
                let alone = theirs(&peer).is_empty();
                wanted.extend(s.near(alone).iter().filter(agreed));
            }
            if shares != std::mem::replace(&mut s.here, shares) {
                let all = s.with.iter().filter(agreed);
                say.extend(all.filter_map(|p| {
                    let (id, what) = match shares {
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
            if shares && !t.news.is_empty() {
                let said = split(t.news.iter());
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
        for mut to in sends.into_values() {
            to.sort_unstable();
            let of = to.len();
            for (nth, (who, id)) in to.iter().enumerate() {
                let near = near(nth, of).into_iter().map(|n| to[n].0);
                st.say_turn(who, *id, (nth as u32, of as u32), near.collect());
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

#[cfg(kani)]
pub(super) mod proofs {
    use super::*;
    use crate::engine::{
        pieces::Piece,
        ranges::known::{any, has_byte},
        whole::{any_one, anything, one},
    };
    use std::cmp::PartialEq as Same;

    fn any_rank(_: u64, _: (u32, u32)) -> u8 {
        // It's somebody's turn in the end.
        static mut SKIPS: bool = false;
        let skips = unsafe { std::mem::replace(&mut *std::ptr::addr_of_mut!(SKIPS), true) };
        kani::any_where(|n| *n <= 2 && (!skips || *n == 0))
    }

    /// Two of the others, who may have said anything so far.
    pub fn with_others(who: [PeerId; 2]) -> Box<Swarm> {
        let other = || Other {
            has: any(),
            soon: [any(), any()],
            broken: any(),
            here: kani::any(),
            past: Past {
                fails: kani::any_where(|n| *n < 1 << 30),
                moods: kani::any(),
                ..Past::default()
            },
            ..Other::default()
        };
        Box::new(Swarm {
            id: TransferId([0; 16]),
            me: PeerId([0; 32]),
            with: who.to_vec(),
            part: 1,
            turn: None,
            near: Vec::new(),
            far: Far::default(),
            others: Others::of([Some((who[0], other())), Some((who[1], other())), None]),
            here: true,
            looked: crate::engine::whole::now(),
            told: 0,
            got: 0,
            given: 0,
        })
    }

    /// Whether they're still among those who take part, and are said to have the byte.
    pub fn knows(s: &Swarm, who: &PeerId) -> (bool, Option<bool>) {
        let has = s.others.get(who).map(|o| has_byte(&o.has));
        (s.with.contains(who), has)
    }

    /// Whatever the others say that they have, and don't send: a piece that waits is asked of the
    /// sender in the end, unless one of them has just promised it.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::stub(Ranges::has_all, crate::engine::ranges::known::has_all)]
    #[kani::stub(Ranges::next, crate::engine::ranges::known::part)]
    #[kani::stub(Ranges::next_missing, crate::engine::ranges::known::next_missing)]
    #[kani::stub(rank, any_rank)]
    fn the_sender_is_asked_in_the_end() {
        any_one();
        let piece = Piece {
            at: one().byte,
            len: kani::any_where(|n| *n > 0),
            ..anything()
        };
        kani::assume(piece.at < 1 << 60);
        let it = crate::engine::pieces::known::waits::<u8>(piece, kani::any());
        let has = any();
        let choice = |round: u8| Choice {
            has: None,
            round,
            part: kani::any_where(|n| *n > 0),
            turn: (0, 0),
            have: vec![&has],
            soon: Vec::new(),
        };
        let mut from = Key::default();
        let (some, _) = choice(LAST[0]).some(&it, &mut from, 1, 1);
        assert!(some.first() == Some(&(piece.at, piece.len)));
        std::mem::forget((some, it));
    }

    /// It's the next one's turn, or nobody's yet.
    fn next<'a: 'a>(_: &Choice<'a>, at: u64) -> Option<u64> {
        static mut SKIPS: bool = false;
        let skips = unsafe { std::mem::replace(&mut *std::ptr::addr_of_mut!(SKIPS), true) };
        kani::any_where(|on: &Option<u64>| {
            if skips {
                *on == Some(at)
            } else {
                on.is_none_or(|on| on >= at)
            }
        })
    }

    /// What someone is asked for next waits, and nothing is in it twice.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::stub(Ranges::has_all, crate::engine::ranges::known::has_all)]
    #[kani::stub(Choice::next, next)]
    fn nobody_is_asked_twice_at_once() {
        any_one();
        let piece = || Piece {
            at: kani::any_where(|at| *at < 1 << 60),
            len: kani::any_where(|n| *n > 0),
            ..anything()
        };
        let both = [(piece(), kani::any()), (piece(), kani::any())];
        let it = crate::engine::pieces::known::both::<u8>(both);
        let has = any();
        let choice = Choice {
            has: kani::any::<bool>().then_some(&has),
            round: 0,
            part: 1,
            turn: (0, 0),
            have: Vec::new(),
            soon: Vec::new(),
        };
        let mut from = kani::any();
        let (some, _) = choice.some(&it, &mut from, 2, u64::MAX);
        let [a, b, c] = some.each();
        assert!(c.is_none() && (a.is_none() || a.map(|a| a.0) != b.map(|b| b.0)));
        for one in [a, b].into_iter().flatten() {
            assert!(it.place(one.0) == Some(crate::engine::get::Where::Todo));
        }
        kani::cover!(some.len() == 2, "both");
        kani::cover!(some.is_empty(), "none");
        std::mem::forget((some, it));
    }

    /// Whatever one of the others says that they'll have soon, and how often: for the same byte
    /// nobody waits for longer than until it's looked through twice, and never again after that.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(Ranges::insert, crate::engine::ranges::known::insert)]
    #[kani::stub(Ranges::remove, crate::engine::ranges::known::remove)]
    #[kani::stub(Ranges::count, crate::engine::ranges::known::count)]
    #[kani::stub(Ranges::is_empty, crate::engine::ranges::known::is_empty)]
    #[kani::stub(Ranges::is_full, crate::engine::ranges::known::is_full)]
    #[kani::stub(Ranges::note, crate::engine::ranges::known::note)]
    #[kani::stub(Ranges::unnote, crate::engine::ranges::known::unnote)]
    #[kani::stub(Ranges::next, crate::engine::ranges::known::next)]
    fn a_promise_counts_once() {
        any_one();
        let mut o = Other {
            has: any(),
            soon: [any(), any()],
            broken: any(),
            past: Past {
                late: kani::any_where(|n| *n <= 2 * LATE),
                ..Past::default()
            },
            ..Other::default()
        };
        let waits = |o: &Other| has_byte(&o.soon[0]) || has_byte(&o.soon[1]);
        // If too much was broken, they aren't believed at all.
        let never = |o: &Other| has_byte(&o.broken) && !waits(o) || o.broken.is_full();
        let (was, long) = (never(&o), has_byte(&o.soon[1]));
        match kani::any() {
            0u8 => o.asked([kani::any()..kani::any()].into_iter()),
            1 => o.has(kani::any()..kani::any()),
            _ => {
                o.looks();
                assert!(!has_byte(&o.soon[0]));
                assert!(!long || never(&o));
            }
        }
        assert!(!was || never(&o));
        assert!(!o.broken.is_full() || !o.is_believed());
        std::mem::forget(o);
    }

    /// One that nothing is known of.
    fn node() -> std::mem::ManuallyDrop<Node> {
        let inner = Arc::<std::mem::MaybeUninit<Inner>>::new_uninit();
        let policy = Arc::<std::mem::MaybeUninit<SharedPolicy>>::new_uninit();
        let changers = Arc::<std::mem::MaybeUninit<Changers>>::new_uninit();
        unsafe {
            let inner: Arc<Inner> = std::mem::transmute(inner);
            std::ptr::write(std::ptr::addr_of!(inner.policy).cast_mut().cast(), policy);
            let its = std::ptr::addr_of!(inner.changers).cast_mut();
            std::ptr::write(its.cast(), changers);
            std::mem::ManuallyDrop::new(Node { inner })
        }
    }

    /// Whether they've had enough, whether each of two can be read, and whether everybody still
    /// agrees after that.
    static mut CASE: (bool, [bool; 2], bool) = (false, [false; 2], false);

    fn sought_by(
        _: &Node,
        _: &PeerId,
        _: &TransferId,
        all: Vec<At>,
    ) -> Option<Vec<(At, Option<Places>)>> {
        match unsafe { CASE.0 } {
            true => None,
            false => Some(vec![(all[0], Some(Vec::new())), (all[1], Some(Vec::new()))]),
        }
    }

    fn gives_to(_: &Node, _: &PeerId, id: &TransferId, _: u64) -> Option<TransferId> {
        unsafe { CASE.2 }.then_some(*id)
    }

    fn with_another(_: &Node, _: &PeerId, _: &TransferId, _: At, _: &Asked) -> Vec<At> {
        vec![unsafe { BOTH[1] }]
    }

    fn reads(_: &Places, _: u32) -> Option<Vec<u8>> {
        static mut NTH: usize = 0;
        let nth = unsafe { std::mem::replace(&mut *std::ptr::addr_of_mut!(NTH), 1) };
        match unsafe { CASE.1[nth] } {
            true => Some(Vec::new()),
            false => None,
        }
    }

    fn at_once<R>(what: impl FnOnce() -> R) -> R {
        what()
    }

    fn one_by_one<T: Sync, R: Send>(all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
        all.iter().map(it).collect()
    }

    fn gone<R>(_: &Node, _: &TransferId, _: impl FnOnce(&mut Transfer) -> R) -> Option<R> {
        None
    }

    fn unseen(_: &Node, _: TransferId, _: Option<(u64, u64)>) {}

    /// The two that were asked for, how many of them came to what goes out, and whether that does.
    static mut BOTH: [At; 2] = [(0, 0); 2];
    static mut CAME: usize = 0;
    static mut GOES: Option<bool> = None;

    /// In place of [`give::Pieces::comes`] and [`give::Pieces::served`], which are proven there.
    fn comes(it: &mut give::Pieces, at: At, read: Option<Vec<u8>>) {
        let (_, there, agree) = unsafe { CASE };
        let n = unsafe { CAME };
        assert!(at == unsafe { BOTH[n] } && read.is_some() == (agree && there[n]));
        if read.is_some() {
            it.what.push(at);
        }
        unsafe { CAME += 1 };
    }

    fn served(it: give::Pieces, _: TransferId, packed: Option<(Vec<u8>, Vec<String>)>) -> Served {
        assert!(packed.is_some() != it.what.is_empty());
        unsafe { GOES = Some(packed.is_some()) };
        std::mem::forget((it, packed));
        Served::default()
    }

    fn is_passed_on(enough: bool, comes: [bool; 2], agree: bool) {
        unsafe { CASE = (enough, comes, agree) };
        let node = node();
        unsafe { BOTH = [(kani::any(), 1), (kani::any(), 1)] };
        let asked = std::mem::ManuallyDrop::new(Asked::default());
        let (id, first) = (TransferId([0; 16]), unsafe { BOTH[0] });
        let out = node.passes_on(PeerId([0; 32]), id, first, &asked);
        assert!(out.said.is_empty() && out.pieces.is_none());
        std::mem::forget(out);
        let some = agree && (comes[0] || comes[1]);
        assert!(unsafe { GOES } == (!enough).then_some(some));
        assert!(unsafe { CAME } == if enough { 0 } else { 2 });
        kani::cover!(true, "it can get this far");
    }

    macro_rules! passed_on {
        ($($name:ident: $enough:expr, $comes:expr, $agree:expr;)*) => {
            $(crate::engine::crash::kept! {
                /// Nothing goes out unless everybody still agrees after it was read, and whatever
                /// doesn't is said not to. But who has had it several times isn't told anything.
                #[kani::unwind(4)]
                #[kani::stub(Node::sought_by, sought_by)]
                #[kani::stub(Node::gives_to, gives_to)]
                #[kani::stub(Node::together, with_another)]
                #[kani::stub(Node::with, gone)]
                #[kani::stub(Node::emit_progress, unseen)]
                #[kani::stub(Changers::get, none_changes)]
                #[kani::stub(give::packed, as_it_is)]
                #[kani::stub(give::Pieces::comes, comes)]
                #[kani::stub(give::Pieces::served, served)]
                #[kani::stub(read, reads)]
                #[kani::stub(fsio::as_it_waits, one_by_one)]
                #[kani::stub(crate::engine::waiting, at_once)]
                fn $name() {
                    is_passed_on($enough, $comes, $agree);
                }
            })*
        };
    }

    passed_on! {
        what_is_here_goes_to_who_belongs: false, [true, true], true;
        what_was_read_stays_if_they_do_not_belong_any_more: false, [true, true], false;
        what_is_not_here_is_said_not_to_be: false, [false, true], true;
        who_had_enough_is_told_nothing: true, [true, true], true;
    }

    /// This device, and who was asked about last: whether all of them have agreed.
    static mut ME: PeerId = PeerId([0; 32]);
    static mut ABOUT: Option<[PeerId; 3]> = None;

    fn me(_: &Node) -> PeerId {
        unsafe { ME }
    }

    fn have_agreed(_: &SharedPolicy, all: &[&PeerId]) -> bool {
        unsafe { ABOUT = Some([*all[0], *all[1], *all[2]]) };
        kani::any()
    }

    pub fn is_who(a: &PeerId, b: &PeerId) -> bool {
        let [a, b] = [a, b].map(|it| unsafe { std::mem::transmute::<_, [u128; 2]>(it.0) });
        a[0] == b[0] && a[1] == b[1]
    }

    crate::engine::crash::kept! {
        /// One of the others is somebody else who the same sender sent it to, and all three have
        /// agreed.
        #[kani::unwind(4)]
        #[kani::stub(Node::peer_id, me)]
        #[kani::stub(SharedPolicy::share, have_agreed)]
        #[kani::stub(<PeerId as Same>::eq, is_who)]
        fn who_belongs_was_sent_it_too() {
            let (sender, peer, with): (PeerId, PeerId, [PeerId; 2]) = kani::any();
            unsafe { ME = kani::any() };
            let node = node();
            if !node.is_with(&with, &sender, &peer) {
                return kani::cover!(unsafe { ABOUT.is_some() }, "somebody didn't agree");
            }
            assert!((peer == with[0] || peer == with[1]) && peer != me(&node));
            let about = unsafe { ABOUT }.unwrap();
            assert!(about[0] == me(&node) && about[1] == sender && about[2] == peer);
            kani::cover!(true, "they all have");
        }
    }

    fn as_it_is(data: Vec<u8>, _: bool) -> (Vec<u8>, Vec<String>) {
        (data, Vec::new())
    }

    fn none_changes(_: &Changers, _: &str) -> Option<Arc<dyn crate::engine::change::Changer>> {
        None
    }

    /// Where a file is that has its place.
    fn in_its_place(_: &Path, _: &Got, _: &crate::engine::list::Listed) -> Option<PathBuf> {
        kani::any::<bool>().then(PathBuf::new)
    }

    fn staging(_: &Transfer) -> Option<PathBuf> {
        kani::any::<bool>().then(PathBuf::new)
    }

    fn join<P: AsRef<Path>>(_: &Path, _: P) -> PathBuf {
        PathBuf::new()
    }

    fn check_places(of: Of<'_>, has: bool, placed: bool) {
        let at: At = (one().byte, kani::any_where(|len| *len > 0));
        let Some(places) = of.places(at) else {
            return kani::cover!(has, "it can't be found");
        };
        let places = std::mem::ManuallyDrop::new(places);
        let end = u128::from(at.0) + u128::from(at.1);
        assert!(has && end <= one().bytes.end.into());
        for n in 0..places.len() {
            let (_, from, is) = &places[n];
            assert!(*from == at.0 - one().bytes.start && is.is_some() == placed);
        }
        kani::cover!(placed, "it has its place");
    }

    macro_rules! places {
        ($($(#[$about:meta])* fn $name:ident() $what:block)*) => {$(crate::engine::crash::kept! {
            $(#[$about])*
            #[kani::unwind(4)]
            #[kani::stub(Ranges::has, crate::engine::ranges::known::has)]
            #[kani::stub(Ranges::has_all, crate::engine::ranges::known::has_all)]
            #[kani::stub(List::at, crate::engine::list::known::at)]
            #[kani::stub(place_of, in_its_place)]
            #[kani::stub(Transfer::staging_dir, staging)]
            #[kani::stub(std::path::Path::join, join)]
            fn $name() $what
        })*};
    }

    places! {
        /// What's kept for the others: only what's here is looked for, in one file and where it is in
        /// that, and that file has to be what was received.
        fn only_what_is_kept_is_passed_on() {
            any_one();
            let mut k = std::mem::ManuallyDrop::new(anything::<Keeps>());
            unsafe {
                std::ptr::write(&mut k.has, any());
                std::ptr::write(&mut k.got.placed, any());
                std::ptr::write(&mut k.dest, PathBuf::new());
                std::ptr::write(&mut k.list, crate::engine::list::known::any());
            }
            let placed = crate::engine::ranges::known::has_file(&k.got.placed);
            check_places(Of::Kept(&k), has_byte(&k.has), placed);
        }

        /// The same of what's still on its way: only what's checked and written.
        fn only_what_is_here_is_passed_on() {
            any_one();
            let mut t = std::mem::ManuallyDrop::new(anything::<Transfer>());
            unsafe {
                std::ptr::write(&mut t.get.here, any());
                std::ptr::write(&mut t.get.got.placed, any());
                std::ptr::write(&mut t.get.got.moving, Default::default());
                std::ptr::write(&mut t.rec.dest, Some(PathBuf::new()));
                std::ptr::write(&mut t.list, Some(crate::engine::list::known::any()));
            }
            let placed = crate::engine::ranges::known::has_file(&t.get.got.placed);
            check_places(Of::Going(&t), has_byte(&t.get.here), placed);
            kani::cover!(!placed, "it's on its way there");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{get::Where, ranges::NOTED};

    /// Each part is one's own for exactly one of them, and the next in turn for at most one, who in
    /// the long run get as much of it as the others.
    #[test]
    fn everyone_begins_with_something_else() {
        for of in 1..=12u32 {
            let mut first = vec![0; of as usize];
            for part in 0..of as u64 * of as u64 * 3 {
                let ranks: Vec<_> = (0..of).map(|nth| rank(part, (nth, of))).collect();
                let all = |r| ranks.iter().filter(|x| **x == r).count();
                assert!(all(0) == 1 && all(1) <= 1, "{part} of {of}: {ranks:?}");
                first[ranks.iter().position(|r| *r == 0).unwrap()] += 1;
            }
            assert!(first.iter().all(|n| *n == first[0]), "{first:?}");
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

    const PART: u64 = SMALL;
    const LEN: u32 = PART as u32 / 4;

    /// A transfer of so many bytes that nothing is here of, in equal pieces, and those of `with`.
    fn one(bytes: u64, with: &[PeerId]) -> (Get, Box<Swarm>) {
        let mut rec = Record::new(TransferId([1; 16]), with[0], rules::Deal::give());
        rec.deal.sends = false;
        rec.bytes = bytes;
        rec.common = Some(TransferId([2; 16]));
        rec.share = Some(Share {
            id: TransferId([3; 16]),
            with: with[1..].to_vec(),
        });
        let mut get = Get::default();
        for at in (0..bytes).step_by(LEN as usize) {
            let piece = get::Piece {
                at,
                file: 0,
                start: 0,
                len: LEN,
                hash: [0; 32],
                turn: 0,
            };
            get.pieces.add(piece, 1, false);
            get.pieces.put(at, Where::Todo);
        }
        (get, Swarm::new(&rec, with[1]).unwrap())
    }

    /// Whoever has what, and has asked for what: in each round it's asked for what belongs into it,
    /// all of it, and nothing twice. In the end that's all there is.
    #[test]
    fn all_of_it_is_asked_for_in_its_round() {
        let mut last = 7u64;
        let mut dice = |sides: u64| {
            last ^= last << 13;
            last ^= last >> 7;
            last ^= last << 17;
            last % sides
        };
        let with: Vec<_> = (0..5).map(|n| PeerId([n; 32])).collect();
        let now = Instant::now();
        for nth in 0..300 {
            let (mut get, mut s) = one(40 * PART, &with);
            assert_eq!(s.part, PART);
            let mut some = |most| {
                let all = (0..dice(most)).map(|_| {
                    let (from, len) = (dice(160), 1 + dice(30));
                    from * u64::from(LEN)..(from + len).min(160) * u64::from(LEN)
                });
                all.collect::<Ranges>()
            };
            for who in &with[2..] {
                let o = s.others.entry(*who).or_default();
                some(6).iter().for_each(|r| o.has(r));
                o.asked(some(4).iter());
            }
            for at in some(4).iter().flat_map(|r| r.step_by(LEN as usize)) {
                get.pieces.put(at, Where::Asked);
            }
            let who = with[[0, 2][nth % 2]];
            let sender = who == with[0];
            let turn = s.turn();
            let todo = get.pieces.todo(Key::default()).map(|(key, _)| key);
            let (mut left, mut round) = (BTreeSet::from_iter(todo), 0);
            let others = &s.others;
            let have = Vec::from_iter(others.values().map(|o| o.has.clone()));
            let soon = Vec::from_iter(others.values().map(|o| o.soon[0].clone()));
            let theirs = others.get(&who).map(|o| o.has.clone());
            let fits = |round: u8, at: u64| {
                let any = |all: &[Ranges]| all.iter().any(|set| set.has(at));
                let rank = rank(at / PART, turn);
                match (&theirs, round) {
                    (None, 0..=2) => rank <= round && !any(&have) && !any(&soon),
                    (None, _) => rank + 3 <= round && !any(&soon),
                    (Some(has), 0..=2) => has.has(at) && rank <= round && !any(&soon),
                    (Some(has), _) => has.has(at),
                }
            };
            loop {
                let (some, none) = s.wants(&who, &mut get, (3, u64::MAX), false, now);
                assert_eq!(none, some.is_empty());
                if none {
                    break;
                }
                for (at, _) in some {
                    // Nothing of an earlier round is left.
                    while !fits(round, at) {
                        assert!(!left.iter().any(|(_, at)| fits(round, *at)));
                        round += 1;
                    }
                    assert!(left.remove(&(1, at)), "{at} once more");
                    get.pieces.put(at, Where::Asked);
                }
            }
            let last = LAST[usize::from(!sender)];
            assert!(!left.iter().any(|(_, at)| fits(last, *at)));
            // What comes back is asked for again.
            if let Some(at) = (0..40 * PART)
                .step_by(LEN as usize)
                .find(|at| fits(last, *at))
            {
                get.pieces.put(at, Where::Todo);
                let (some, _) = s.wants(&who, &mut get, (3, u64::MAX), false, now);
                assert_eq!(some, [(at, LEN)]);
            }
        }
    }

    /// Someone has a bit here and there of a large file, and so has everyone else: looking for more
    /// takes no longer than it has to, however often they say something.
    #[test]
    fn looking_for_more_is_never_much_work() {
        let with: Vec<_> = (0..10).map(|n| PeerId([n; 32])).collect();
        let (mut get, mut s) = one(100_000 * u64::from(LEN), &with);
        for (n, who) in with[2..].iter().enumerate() {
            let o = s.others.entry(*who).or_default();
            let len = u64::from(LEN);
            let ranges = (0..12_500).map(|i| (i * 8 + n as u64) * len);
            ranges.for_each(|at| o.has(at..at + len));
        }
        let start = std::time::Instant::now();
        let mut came = 0;
        for nth in 0..4000 {
            let who = &with[2 + nth % 8];
            if nth % 100 == 0 {
                s.others.get_mut(who).unwrap().looks_anew();
            }
            let (some, _) = s.wants(who, &mut get, (4, u64::MAX), false, Instant::now());
            came += some.len();
            some.iter()
                .for_each(|(at, _)| _ = get.pieces.put(*at, Where::Asked));
        }
        let took = start.elapsed();
        assert!(came > 10_000 && took.as_secs() < 5, "{came} in {took:?}");
    }

    /// Whatever someone says they have or will have, only so many separate pieces of it are noted.
    #[test]
    fn nobody_fills_the_memory() {
        let many = 2 * NOTED as u64;
        let mut o = Other::default();
        o.soon[0].insert(0..many * 3);
        let mut most = 0;
        for n in 0..many {
            o.has(n * 3..n * 3 + 1);
            most = most.max(o.soon[0].parts());
        }
        assert_eq!((o.has.parts(), most), (NOTED, NOTED));
        o.has(1..2);
        assert_eq!((o.has.parts(), o.has.has(1)), (NOTED, true));
        o.asked(std::iter::repeat_n(0..many * 3, 1000));
        assert_eq!(o.soon[0].parts(), LOOKS);
    }

    /// Who isn't one of them any more gets nothing, also of what was being read as that ended.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_being_read_is_only_for_who_still_belongs() {
        use crate::transport::MemNetwork;
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        let cfg = NodeConfig::new(at("state"), at("elsewhere"));
        let net = Arc::new(MemNetwork::new().transport("ann"));
        let ann = NodeBuilder::new(Identity::generate(), cfg).transport(net);
        let ann = ann.start().await.unwrap();
        let [bob, sender] = [1, 2].map(|n| Identity::from_seed([n; 32]).peer_id());
        std::fs::create_dir(at("got")).unwrap();
        std::fs::write(at("got/file"), "1").unwrap();
        let mut list = List::new(at("list")).unwrap();
        let file = std::fs::metadata(at("got/file")).unwrap();
        list.push(walk::entry("file".into(), &file)).unwrap();
        list.save().unwrap();
        let id = TransferId([7; 16]);
        let mut first = Ranges::default();
        first.insert(0..1);
        let got = Got {
            placed: first.clone(),
            ..Got::default()
        };
        let keeps = Keeps {
            own: id,
            sender,
            with: vec![ann.peer_id(), bob],
            list,
            got,
            dest: at("got"),
            has: first,
            others: HashSet::new(),
            given: HashMap::new(),
            until: Instant::now() + KEEP,
            metered: true,
            held: false,
        };
        ann.inner.st.lock().unwrap().keeps.insert(id, keeps);
        for stays in [true, false] {
            let all = HashSet::from([ann.peer_id(), bob, sender]);
            ann.inner.policy.set_groups(vec![all]);
            let hangs = disk::Hangs::new(&at("got"));
            let node = ann.clone();
            let asked = async move { node.passes_on(bob, id, (0, 1), &Asked::default()) };
            let asked = tokio::spawn(asked);
            tokio::time::sleep(Duration::from_millis(200)).await;
            if !stays {
                ann.inner.policy.set_groups(Vec::new());
            }
            drop(hangs);
            let served = asked.await.unwrap();
            assert_eq!(served.pieces.is_some(), stays);
            assert_eq!(served.said.is_empty(), stays);
        }
    }
}
