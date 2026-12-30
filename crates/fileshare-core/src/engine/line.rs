//! What was asked for of a transfer, and what came until it's written. Each has a
//! line of its own: a disk that hangs or a slow module holds up no other transfer,
//! not even one from the same device. As who reads what comes never waits for them,
//! no more is asked for than there's room for, and what nobody asked for is left
//! out if there's none.

#[cfg(kani)]
use super::small::{watch, HashMap};
use super::{
    change::Packed,
    deal::Transfer,
    get::{Where, Write},
    take::InFlight,
    Node, State,
};
use crate::{id::PeerId, manifest::TransferId};
#[cfg(not(kani))]
use std::collections::HashMap;
use std::collections::VecDeque;
#[cfg(not(kani))]
use tokio::sync::watch;

/// Messages of one transfer that are checked and written side by side, unless
/// that many are of all: each takes a thread.
const WRITES: usize = if cfg!(test) { 2 } else { 4 };
const WRITES_OF_ALL: usize = 64;
/// How many bytes of all transfers may be on their way or wait here. One chunk of
/// each may be in any case.
const MOST: u64 = if cfg!(any(
    target_os = "ios",
    target_os = "android",
    target_family = "wasm"
)) {
    64 << 20
} else if cfg!(test) {
    4 << 20
} else {
    128 << 20
};

/// Modules may make a chunk half as long again, and so much more.
const LONGER: u64 = 4096;

#[derive(Default)]
pub(super) struct Line {
    pub waits: VecDeque<Came>,
    /// How many are being written.
    at_work: usize,
    /// How many bytes that is, together with what's `unpacked`. And how many pieces.
    here: u64,
    count: usize,
    /// Chunks that modules have to change back first, and how much they take up.
    pub unpacked: HashMap<u64, u64>,
    packed: VecDeque<Packed>,
    /// How many of them are being changed back.
    unpacking: usize,
    /// Gone once nobody waits for those any more.
    goes: watch::Sender<()>,
}

/// Says whether someone still waits for what's changed back.
pub(super) type Goes = watch::Receiver<()>;

/// How many bytes of what was asked of whom don't come.
pub(super) type Back = HashMap<PeerId, u64>;

/// Chunks that were asked for, until they come.
#[derive(Default)]
pub(super) struct OnTheWay {
    all: HashMap<u64, InFlight>,
    bytes: u64,
    /// How much of it was given up, by whom it was asked of, and not yet given
    /// back to the limits.
    back: Back,
}

impl std::ops::Deref for OnTheWay {
    type Target = HashMap<u64, InFlight>;
    fn deref(&self) -> &Self::Target {
        &self.all
    }
}

impl<'a> IntoIterator for &'a OnTheWay {
    type Item = (&'a u64, &'a InFlight);
    type IntoIter = <&'a HashMap<u64, InFlight> as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        self.all.iter()
    }
}

impl OnTheWay {
    pub fn insert(&mut self, chunk: u64, of: InFlight) {
        self.bytes += of.len;
        let before = self.all.insert(chunk, of);
        self.bytes -= before.map_or(0, |of| of.len);
    }

    /// It came, or isn't wanted any more. Whether it had been asked for.
    pub fn remove(&mut self, chunk: &u64) -> bool {
        let of = self.all.remove(chunk);
        self.bytes -= of.as_ref().map_or(0, |of| of.len);
        of.is_some()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// None of it is wanted now.
    pub fn clear(&mut self) {
        self.gives_up(|_, _| true);
    }

    /// Those don't come: they may be asked for again.
    pub fn gives_up(&mut self, mut which: impl FnMut(&u64, &InFlight) -> bool) {
        self.all.retain(|chunk, of| {
            let gone = which(chunk, of);
            if gone {
                self.bytes -= of.len;
                *self.back.entry(of.who).or_default() += of.len;
            }
            !gone
        });
    }

    /// How many bytes that was since this was last asked.
    pub fn given_up(&mut self) -> Back {
        std::mem::take(&mut self.back)
    }
}

/// What all transfers together have here or asked for.
#[derive(Clone, Copy, Default)]
pub(super) struct Full {
    pub bytes: u64,
    /// How many messages are being written.
    at_work: usize,
    /// Of how many transfers something is received now.
    among: u64,
}

impl Full {
    /// How much more one that has `its` may ask for, and a bit more than that if it
    /// ends within a chunk. Half of what there is goes to who comes first, and of
    /// the other each has a share, as some may have to wait for long.
    pub fn room(&self, its: u64) -> u64 {
        let free = (MOST / 2).saturating_sub(self.bytes);
        let share = (MOST / 2 / self.among.max(1)).saturating_sub(its);
        let share = share.min(MOST.saturating_sub(self.bytes));
        free.max(share).max((its == 0).into())
    }

    /// Whether what came can stay: it takes up `size`, and `asked` is what was asked
    /// for with it. For that there's room, also if modules made it somewhat longer.
    pub fn takes(&self, its: u64, asked: u64, size: u64) -> bool {
        let (its, bytes) = (its - asked, self.bytes - asked);
        let expected = asked > 0 && size <= asked + asked / 2 + LONGER;
        expected || size == 0 || its == 0 || size <= Full { bytes, ..*self }.room(its)
    }
}

/// Pieces that came together, one after the other in `data`: where each is on the tape, how long it
/// is, and where to write it, if it's wanted.
pub(super) struct Came {
    pub from: Option<PeerId>,
    pub expected: Vec<Expected>,
    pub data: Vec<u8>,
}

pub(super) type Expected = (u64, u32, Vec<Write>);

/// What became of one that was wanted. None if it's something else than it should be.
pub(super) type Wrote = (Write, Option<std::io::Result<()>>);

impl Line {
    /// How many bytes of it are here.
    pub fn here(&self) -> u64 {
        self.here
    }

    /// How many pieces of it are.
    pub fn count(&self) -> usize {
        self.count + self.unpacked.len()
    }

    /// If it's to be written now, that's what comes back.
    pub fn add(&mut self, came: Came, all: &Full) -> Option<Came> {
        self.here += came.data.len() as u64;
        self.count += came.expected.len();
        let most = if all.at_work < WRITES_OF_ALL {
            WRITES
        } else {
            1
        };
        if self.at_work < most {
            self.at_work += 1;
            return Some(came);
        }
        self.waits.push_back(came);
        None
    }

    /// Those `n` were written. What to write next.
    fn wrote(&mut self, size: u64, n: usize) -> Option<Came> {
        self.here -= size;
        self.count -= n;
        let next = self.waits.pop_front();
        self.at_work -= usize::from(next.is_none());
        next
    }

    /// A chunk that takes up `size`. If someone has to begin with changing it back,
    /// it's until what comes back here is over.
    pub fn unpack(&mut self, packed: Packed, size: u64) -> Option<Goes> {
        self.here += size;
        self.unpacked.insert(packed.at.0, size);
        self.packed.push_back(packed);
        (self.unpacking < WRITES).then(|| {
            self.unpacking += 1;
            self.goes.subscribe()
        })
    }

    /// The next one of them.
    pub fn next_packed(&mut self, goes: &Goes) -> Option<Packed> {
        goes.has_changed().ok()?;
        let next = self.packed.pop_front();
        self.unpacking -= usize::from(next.is_none());
        next
    }

    /// It's changed back, or can't be. Whether someone waits for it.
    pub fn is_unpacked(&mut self, chunk: &u64, goes: &Goes) -> bool {
        let len = goes.has_changed().ok();
        let len = len.and_then(|_| self.unpacked.remove(chunk));
        self.here -= len.unwrap_or_default();
        len.is_some()
    }
}

impl State {
    pub(super) fn full(&self) -> Full {
        let mut all = Full::default();
        for t in self.transfers.going() {
            all.bytes += t.load();
            all.at_work += t.line.at_work;
            all.among += u64::from(!t.sends() && t.rec.deal.runs());
        }
        all
    }
}

impl Transfer {
    /// How many bytes of it were asked for, or are here and not written yet.
    pub(super) fn load(&self) -> u64 {
        self.inflight.bytes + self.line.here
    }

    /// Nothing more is to be written of it, but for what's being written.
    pub(super) fn stops(&mut self) {
        self.nothing_comes(|_| true);
        self.nothing_waits();
    }

    pub(super) fn nothing_waits(&mut self) {
        self.line.goes = watch::Sender::default();
        self.line.packed.clear();
        self.line.unpacking = 0;
        for (at, len) in self.line.unpacked.drain() {
            self.line.here -= len;
            if self.get.pieces.place(at) == Some(Where::Asked) {
                self.get.pieces.put(at, Where::Todo);
            }
        }
        for came in std::mem::take(&mut self.line.waits) {
            self.line.here -= came.data.len() as u64;
            self.line.count -= came.expected.len();
            let to = came.expected.iter().flat_map(|(.., to)| to);
            to.for_each(|w| self.get.not_written(&w.piece));
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
impl Transfer {
    /// What's counted is what's there, and how much of it is here.
    pub(super) fn counted(&self) -> u64 {
        let line = &self.line;
        let asked = self.inflight.values().map(|of| of.len).sum::<u64>();
        assert_eq!(self.inflight.bytes, asked);
        let waits = line.waits.iter().map(|came| came.data.len() as u64);
        let waits = waits.sum::<u64>();
        let known = waits + line.unpacked.values().sum::<u64>();
        // The rest is being written.
        assert!(line.here >= known && (line.here == known || line.at_work > 0));
        assert!(line.at_work <= WRITES && line.unpacking <= WRITES);
        assert!(line.waits.is_empty() || line.at_work > 0);
        assert!(line.packed.is_empty() || line.unpacking > 0);
        assert!(line.packed.len() <= line.unpacked.len());
        let packed = line.packed.iter().map(|p| p.data.len() as u64);
        waits + packed.sum::<u64>()
    }
}

#[cfg(all(test, target_os = "linux"))]
impl State {
    /// If nobody sends what wasn't asked for, no more than there's room for is on
    /// its way or here, and `chunk` for each. Modules may make it longer.
    pub(super) fn is_sound(&self, chunk: u64) {
        let here: u64 = self.transfers.going().map(Transfer::counted).sum();
        let (all, some) = (self.full().bytes, self.transfers.going().count() as u64);
        assert!(all <= MOST + some * 2 * chunk, "{all} of {some}");
        assert!(here <= all, "{here} of {all} is here");
    }
}

impl Node {
    /// Write what came, and then what waits behind it.
    pub(super) fn write_out(&self, id: TransferId, came: Came) {
        let Came {
            from,
            expected,
            data,
        } = came;
        self.apart(("write", id, expected), move |node, (_, id, expected)| {
            let mut rest = &data[..];
            let n = expected.len();
            let mut wrote = Vec::new();
            for (_, len, to) in expected {
                let piece = rest.split_off(..len as usize).unwrap_or_default();
                wrote.extend(node.write(to, piece));
            }
            let size = data.len() as u64;
            node.then(("wrote", id, wrote), move |node, (_, id, wrote)| {
                let next = node.with(&id, |t| t.line.wrote(size, n)).flatten();
                if let Some(next) = next {
                    node.write_out(id, next);
                }
                node.wrote(id, from, wrote);
            });
        });
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::manifest::MAX_CHUNK_SIZE;

    const CHUNK: u64 = MAX_CHUNK_SIZE as u64;

    /// Nothing waits unless someone is at work, who takes the next one when they're done.
    fn goes_on(it: &Line) -> bool {
        (it.waits.is_empty() || it.at_work > 0) && (it.packed.is_empty() || it.unpacking > 0)
    }

    /// Whatever happens to what came, in whatever order: it doesn't wait for ever.
    #[kani::proof]
    #[kani::unwind(4)]
    fn nothing_waits_alone() {
        let came = || Came {
            from: None,
            expected: Vec::new(),
            data: Vec::new(),
        };
        let packed = |at| Packed {
            at: (at, 0),
            by: Vec::new(),
            data: Vec::new(),
        };
        let mut it = known::line(None);
        it.at_work = kani::any();
        it.count = 0;
        if kani::any() {
            it.waits.push_back(came());
        }
        if kani::any() {
            it.packed.push_back(packed(kani::any()));
        }
        kani::assume(goes_on(&it) && it.at_work < usize::MAX);
        match kani::any() {
            0u8 => {
                let now = it.add(came(), &known::full(it.here));
                assert!(now.is_some() || !it.waits.is_empty());
                std::mem::forget(now);
            }
            1 => {
                // Whoever is done was at work.
                kani::assume(it.at_work > 0);
                std::mem::forget(it.wrote(0, 0));
            }
            2 => std::mem::forget(it.unpack(packed(kani::any()), kani::any::<u32>().into())),
            3 => {
                kani::assume(it.unpacking > 0);
                std::mem::forget(it.next_packed(&known::goes()));
            }
            _ => _ = it.is_unpacked(&kani::any(), &known::goes()),
        }
        assert!(goes_on(&it));
        std::mem::forget(it);
    }

    fn full(bytes: u64) -> Full {
        Full {
            bytes,
            at_work: 0,
            among: kani::any::<u16>().into(),
        }
    }

    fn some(most: u64) -> u64 {
        kani::any_where(|n| *n <= most)
    }

    /// However many there are and whatever each may have as its share: together
    /// they never have more than there's room for, but for one chunk of each. Who
    /// has nothing can always ask for one.
    #[kani::proof]
    fn no_more_is_asked_for_than_there_is_room_for() {
        // What one of them has, and all others together: of those, so much is the
        // first chunk of one.
        let (its, others) = (some(1 << 40), some(1 << 40));
        let first_of_others = some(others);
        let fits = |its: u64| its + others <= MOST + its.min(CHUNK) + first_of_others;
        kani::assume(fits(its));
        let room = full(its + others).room(its);
        assert!(room > 0 || its > 0);
        // It asks for chunks until it has that much.
        let asks: u64 = kani::any();
        kani::assume(asks == 0 || room > 0 && asks < room + CHUNK);
        assert!(fits(its + asks));
    }

    const MESSAGE: u64 = crate::wire::MAX_MESSAGE as u64;
    const CHUNKS: u64 = super::super::MAX_INFLIGHT as u64;

    /// Of one transfer: what's here, what was asked for, and in how many chunks.
    struct One {
        here: u64,
        asked: u64,
        chunks: u64,
    }

    impl One {
        fn load(&self) -> u64 {
            self.here + self.asked
        }

        /// What it's going to be if all of that comes as long as it may, but for
        /// two messages.
        fn more(&self) -> u64 {
            let all = self.load() + self.asked / 2 + LONGER * self.chunks;
            all.saturating_sub(2 * MESSAGE)
        }
    }

    /// All that can come of what these have is never more than half as much again as
    /// there's room for, but for two messages of each.
    fn fits(one: &One, more_of_others: u64) -> bool {
        one.more() + more_of_others <= MOST + MOST / 2
    }

    fn one() -> One {
        // More than that isn't possible, as it fits.
        One {
            here: some(2 * MOST),
            asked: some(2 * MOST),
            chunks: some(CHUNKS),
        }
    }

    /// If they have no more than there's room for, and a chunk, it fits.
    #[kani::proof]
    fn what_there_is_room_for_fits() {
        let (one, others) = (one(), some(1 << 40));
        kani::assume(one.load() + others <= MOST + CHUNK);
        // It's the most for them if it's all of one of them, and asked for.
        let others = (others + others / 2 + LONGER * CHUNKS).saturating_sub(2 * MESSAGE);
        assert!(fits(&one, some(others)));
    }

    /// Whoever sends whatever they like, in answer or unasked, and as long as they
    /// like: it fits as before. Either that's so, or it isn't more than before.
    fn still_fits(one: &One, before: u64, others: u64) {
        let more = one.more();
        assert!(more == 0 || more <= before || one.load() + others <= MOST + CHUNK);
    }

    /// All that's needed of [`Full::room`] here.
    fn any_room(all: &Full, its: u64) -> u64 {
        some(MOST.saturating_sub(all.bytes).max((its == 0).into()))
    }

    #[kani::proof]
    fn room_is_only_what_there_is() {
        let all = full(some(1 << 40));
        let its = some(all.bytes);
        assert!(all.room(its) <= MOST.saturating_sub(all.bytes).max((its == 0).into()));
    }

    #[kani::proof]
    #[kani::stub(Full::room, any_room)]
    fn there_is_room_for_what_is_asked_for() {
        let (mut one, others) = (one(), some(1 << 40));
        let before = one.more();
        let (room, asks) = (full(one.load() + others).room(one.load()), some(1 << 40));
        kani::assume(room > 0 && asks < room + CHUNK);
        one.asked += asks;
        one.chunks = some(CHUNKS);
        still_fits(&one, before, others);
    }

    /// With what was asked for of it, in at least one chunk, and what wasn't.
    #[kani::proof]
    #[kani::stub(Full::room, any_room)]
    fn there_is_room_for_all_that_comes() {
        let (mut one, others) = (one(), some(1 << 40));
        let (of, size) = (some(2 * MOST), some(MESSAGE));
        let chunks = one.chunks + some(CHUNKS) + u64::from(of > 0);
        let had = One {
            here: one.here,
            asked: one.asked + of,
            chunks,
        };
        if full(had.load() + others).takes(had.load(), of, size) {
            one.here += size;
        }
        still_fits(&one, had.more(), others);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        cdc::How,
        discovery::MemDiscovery,
        engine::{
            asked::{Asked, ServeReq, What},
            deal::Offer,
            disk::{self, Hangs},
            list::{Entry, List},
            rules::Deal,
            AcceptOptions, Ctl, NodeBuilder, NodeConfig, Reason, SendOptions, SessCtx, Status,
            Wait,
        },
        store::RateLimits,
        transport::MemNetwork,
        wire::{Msg, Region},
        Identity,
    };
    use std::{
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };

    /// Ann and Bob, in two folders.
    async fn two(dir: &Path) -> [Node; 2] {
        let (net, found) = (MemNetwork::new(), MemDiscovery::default());
        let start = |name: &'static str| {
            let at = dir.join(name);
            let mut cfg = NodeConfig::new(at.join("state"), at.join("got"));
            (cfg.cut, cfg.together) = (How::Each(16 << 10), 1);
            cfg.tick = Duration::from_millis(25);
            cfg.request_timeout = Duration::from_secs(1);
            NodeBuilder::new(Identity::generate(), cfg)
                .transport(Arc::new(net.transport(name)))
                .discovery(Arc::new(found.clone()))
                .start()
        };
        let both = [start("ann").await.unwrap(), start("bob").await.unwrap()];
        for node in &both {
            node.announce().await;
        }
        both
    }

    /// It doesn't get smaller, and nothing in it is there twice.
    fn noise(size: usize) -> Vec<u8> {
        let mut all = vec![0; size];
        blake3::Hasher::new().finalize_xof().fill(&mut all);
        all
    }

    /// A file in this folder, that goes into the one of that name there.
    async fn send(from: &Node, to: &Node, what: &Path, into: &Path) -> TransferId {
        std::fs::create_dir_all(what.parent().unwrap()).unwrap();
        std::fs::create_dir_all(into).unwrap();
        std::fs::write(what, noise(2_000_000)).unwrap();
        let sent = from.send(to.peer_id(), vec![what.into()], SendOptions::default());
        let id = sent.await.unwrap();
        until(to, id, |s| *s == Status::AwaitingDecision).await;
        let options = AcceptOptions {
            dest_dir: Some(into.into()),
            ..AcceptOptions::default()
        };
        to.accept(id, options).unwrap();
        id
    }

    async fn until(node: &Node, id: TransferId, is: impl Fn(&Status) -> bool) {
        let is = || node.transfer(&id).is_some_and(|t| is(&t.status));
        assert!(happens(is).await, "{:?}", node.transfer(&id));
    }

    async fn happens(it: impl Fn() -> bool) -> bool {
        let it = async {
            while !it() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let waited = tokio::time::timeout(Duration::from_secs(15), it).await;
        waited.is_ok()
    }

    /// What's received on a drive waits for it, however often its user says to go on, and then goes
    /// on from there. But they can go on without it, if what's in its place now will do.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_drive_that_is_away_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let at = |path: &str| dir.path().canonicalize().unwrap().join(path);
        let [ann, bob] = two(&at("both")).await;
        std::fs::create_dir_all(at("usb/got")).unwrap();
        std::fs::write(at("usb.drive"), "").unwrap();
        let limit = Some(500_000);
        for (n, without) in [false, true].into_iter().enumerate() {
            let what = at(&format!("src/{n}"));
            ann.set_peer_rate_limits(
                bob.peer_id(),
                RateLimits {
                    upload: limit,
                    download: None,
                },
            )
            .unwrap();
            let id = send(&ann, &bob, &what, &at("usb/got")).await;
            let done = || bob.transfer(&id).unwrap().bytes_done;
            assert!(happens(|| done() > 300_000).await);
            bob.pause(id).unwrap();
            // It can be taken out once nothing on it is open any more.
            let used = || {
                let all = std::fs::read_dir("/proc/self/fd").unwrap().flatten();
                let mut all = all.filter_map(|fd| std::fs::read_link(fd.path()).ok());
                all.any(|open| open.starts_with(at("usb")))
            };
            // What's still on its way, or not safe yet, would open it again.
            let has_some = |t: &mut Transfer| {
                let is_safe = t.get.got.safe.count() == t.get.here.count();
                t.keeping || t.line.count() > 0 || !t.inflight.is_empty() || !is_safe
            };
            let busy = || bob.with(&id, has_some) == Some(true);
            for _ in 0..2 {
                assert!(happens(|| !busy() && !used()).await);
                // One more may have been sent before they heard that it's paused.
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let had = done();
            std::fs::rename(at("usb"), at("away")).unwrap();
            let waits = || bob.transfer(&id).unwrap().waits_for(Reason::Place);
            for _ in 0..3 {
                bob.resume(id).unwrap();
                assert!(happens(waits).await, "{had} {:?}", bob.transfer(&id));
                assert_eq!(done(), had);
            }
            let why = bob.transfer(&id).unwrap().waits;
            let named = |w: &Wait| w.text.contains(at("usb").to_str().unwrap());
            assert!(why.iter().any(named), "{why:?}");
            ann.set_peer_rate_limits(bob.peer_id(), RateLimits::default())
                .unwrap();
            if without {
                std::fs::create_dir_all(at("usb/got")).unwrap();
            } else {
                std::fs::rename(at("away"), at("usb")).unwrap();
            }
            // Nobody has to say that it's back.
            if without {
                bob.resume(id).unwrap();
            }
            until(&bob, id, |s| *s == Status::Completed).await;
            let same = |at: PathBuf| std::fs::read(at).unwrap() == std::fs::read(&what).unwrap();
            assert!(same(at(&format!("usb/got/{n}"))));
        }
    }

    /// A disk that hangs, there or here, holds up only what goes to it or comes
    /// from it: not what else the same two send each other, nor that it's
    /// stopped. And nothing is sent twice for that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_disk_that_hangs_holds_up_only_its_transfers() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let at = |name: &str| dir.path().join(name);
        let complete = |s: &Status| *s == Status::Completed;
        for (hangs, from, to) in [("net/2", "a/1", "net/2"), ("net/1", "net/1", "b/2")] {
            let hangs = Hangs::new(&at(hangs));
            let mut slow = Vec::new();
            for n in 0..3 {
                let what = at(from).join(format!("{n}"));
                slow.push(send(&ann, &bob, &what, &at(to)).await);
            }
            for (one, other, name) in [(&ann, &bob, "quick"), (&bob, &ann, "back")] {
                let quick = send(one, other, &at("quick").join(name), &at("there")).await;
                until(other, quick, complete).await;
                until(one, quick, complete).await;
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
            for id in &slow {
                assert_eq!(bob.transfer(id).unwrap().status, Status::Active);
            }
            ann.cancel(slow[2], false).unwrap();
            until(&bob, slow[2], |s| s.is_final()).await;
            drop(hangs);
            for id in &slow[..2] {
                until(&bob, *id, complete).await;
                let came = bob.inner.st.lock().unwrap().transfers[id].raw_bytes;
                assert!(came < 2_200_000, "{came}");
            }
        }
    }

    /// However many go to a disk that hangs, only so much waits for it, and it's
    /// all as before once it answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_waits_for_a_disk_has_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let at = |name: &str| dir.path().join(name);
        let hangs = Hangs::new(&at("net"));
        let mut ids = Vec::new();
        for n in 0..12 {
            ids.push(send(&ann, &bob, &at("a").join(format!("{n}")), &at("net")).await);
        }
        let full = || bob.inner.st.lock().unwrap().full().bytes;
        assert!(happens(|| full() > MOST / 2).await);
        for _ in 0..200 {
            assert!(full() <= MOST + 12 * (16 << 10), "{}", full());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let quick = send(&ann, &bob, &at("b/quick"), &at("here")).await;
        until(&bob, quick, |s| *s == Status::Completed).await;
        drop(hangs);
        for id in ids {
            until(&bob, id, |s| *s == Status::Completed).await;
            let came = bob.inner.st.lock().unwrap().transfers[&id].raw_bytes;
            assert!(came < 2_200_000, "{came}");
        }
        assert_eq!(full(), 0);
    }

    /// Nor does one that hangs there, or here, take what others may have of a limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_disk_that_hangs_uses_up_no_limit() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let at = |name: &str| dir.path().join(name);
        let limits = |upload, download| crate::store::RateLimits { upload, download };
        for (up, down, some) in [(Some(500_000), None, 3), (None, Some(500_000), 1)] {
            let hangs = Hangs::new(&at("net"));
            ann.set_rate_limits(limits(up, None));
            bob.set_rate_limits(limits(None, down));
            let mut stuck = Vec::new();
            for n in 0..some {
                let id = send(&ann, &bob, &at("net").join(format!("{n}")), &at("got")).await;
                told(&ann, &bob, id, &noise(2_000_000), 2_000_000).await;
                stuck.push(id);
            }
            let asked = |id| bob.with(id, |t| t.inflight.bytes()).unwrap();
            let least = down.map_or(1, |_| 800_000);
            assert!(happens(|| stuck.iter().all(|id| asked(id) >= least)).await);
            // What may come in two seconds at most.
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(stuck.iter().all(|id| asked(id) <= 1_020_000));
            let began = std::time::Instant::now();
            let quick = send(&ann, &bob, &at("a/quick"), &at("there")).await;
            let some = || bob.with(&quick, |t| t.raw_bytes > 0) == Some(true);
            assert!(happens(some).await);
            let first = began.elapsed().as_secs_f64();
            // How long it takes until it's safe is up to the disk there.
            let all = || bob.transfer(&quick).unwrap().bytes_done == 2_000_000;
            assert!(happens(all).await);
            let took = began.elapsed().as_secs_f64();
            // Half a megabyte may go at once.
            assert!(first < 2.5 && took < 5.3, "{up:?} {first:.1} {took:.1}");
            until(&bob, quick, |s| *s == Status::Completed).await;
            for node in [&ann, &bob] {
                node.set_rate_limits(limits(None, None));
                let all = node.transfers().into_iter().map(|t| t.id);
                all.for_each(|id| _ = node.cancel(id, false));
            }
            drop(hangs);
        }
    }

    /// Nor what was asked for of one that's over before it came.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_never_came_uses_up_no_limit() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let at = |name: &str| dir.path().join(name);
        let _hangs = Hangs::new(&at("net"));
        // One chunk takes 8 seconds.
        bob.set_rate_limits(crate::store::RateLimits {
            download: Some(2_000),
            ..Default::default()
        });
        for how in ["cancel", "remove", "pause"] {
            let id = send(&ann, &bob, &at("net/slow"), &at("got")).await;
            told(&ann, &bob, id, &noise(2_000_000), 1).await;
            let asked = || bob.with(&id, |t| !t.inflight.is_empty()) == Some(true);
            assert!(happens(asked).await);
            match how {
                "pause" => bob.pause(id).unwrap(),
                _ => bob.cancel(id, false).unwrap(),
            }
            if how == "remove" {
                bob.remove(id).unwrap();
            }
            let began = std::time::Instant::now();
            let quick = send(&ann, &bob, &at("a/quick"), &at("there")).await;
            let some = || bob.with(&quick, |t| t.raw_bytes > 0) == Some(true);
            assert!(happens(some).await);
            assert!(began.elapsed() < Duration::from_secs(3), "{how}");
            bob.cancel(quick, false).unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// And it goes back to who was asked.
    #[test]
    fn what_never_came_is_given_back_to_who_was_asked() {
        let mut all = OnTheWay::default();
        let now = tokio::time::Instant::now();
        let who = [1, 2].map(|n| Identity::from_seed([n; 32]).peer_id());
        for (n, len) in [(0, 1), (1, 20), (0, 300), (1, 4000)] {
            let of = InFlight {
                at: now,
                due: now,
                waited: Duration::ZERO,
                who: who[n],
                sess: 0,
                len,
            };
            all.insert(len, of);
        }
        assert!(all.remove(&1));
        all.gives_up(|at, _| *at == 20);
        assert_eq!(all.given_up(), [(who[1], 20)].into());
        all.clear();
        assert_eq!(all.given_up(), [(who[0], 300), (who[1], 4000)].into());
        assert_eq!((all.bytes, all.given_up().len()), (0, 0));
    }

    /// Bob is told what's in what Ann sends, though she can't read it: this. At least of the first
    /// `some` bytes.
    async fn told(ann: &Node, bob: &Node, id: TransferId, all: &[u8], mut some: u64) -> SessCtx {
        let ctx = {
            let st = bob.inner.st.lock().unwrap();
            let s = &st.sessions[&ann.peer_id()][0];
            SessCtx {
                peer: ann.peer_id(),
                sid: s.id,
                ctl: s.ctl.clone(),
                asked: s.asked.clone(),
                feats: s.feats.clone(),
                probe_ack: s.probe_ack.clone(),
            }
        };
        let asks = |t: &mut Transfer| Vec::from_iter(t.regions.keys().cloned());
        let asks = || bob.with(&id, asks).unwrap_or_default();
        while some > 0 {
            assert!(happens(|| !asks().is_empty()).await);
            for of in asks() {
                some = some.saturating_sub(of.bytes.end - of.bytes.start);
                let files = |t: &mut Transfer| t.list.as_ref()?.some(of.files.clone(), 99).ok();
                let mut cuts = Vec::new();
                for file in bob.with(&id, files).flatten().unwrap() {
                    let its = file.bytes();
                    let its = its.start.max(of.bytes.start)..its.end.min(of.bytes.end);
                    let its = &all[its.start as usize..its.end as usize];
                    cuts.extend(bob.inner.cfg.cut.cut(file.entry.size).bytes(its));
                }
                bob.on_cuts(&ctx, id, of.clone(), (cuts, Vec::new()));
            }
        }
        ctx
    }

    /// 40 files of a byte that Ann sends to Bob, who knows what's in them and has the first. He asks
    /// for the others, but they don't come. He can be told more on the session.
    async fn small_ones(ann: &Node, bob: &Node, from: &Path) -> (TransferId, SessCtx, Hangs) {
        std::fs::create_dir(from).unwrap();
        for n in 0..40u8 {
            std::fs::write(from.join(format!("{n:02}")), [n]).unwrap();
        }
        let sent = ann.send(bob.peer_id(), vec![from.into()], SendOptions::default());
        let id = sent.await.unwrap();
        until(bob, id, |s| *s == Status::AwaitingDecision).await;
        let hangs = Hangs::new(from);
        bob.accept(id, AcceptOptions::default()).unwrap();
        let ctx = told(ann, bob, id, &Vec::from_iter(0..40), 40).await;
        assert!(happens(|| bob.with(&id, |t| t.load() > 0) == Some(true)).await);
        // Who's asked twice may answer twice, also at once.
        let what = (vec![(0, 1); 50], Vec::new());
        bob.on_pieces(&ctx, id, what, vec![0; 50]).unwrap();
        let all = |t: &mut Transfer| (t.get.bytes(), t.load());
        assert!(happens(|| bob.with(&id, all) == Some((1, 39))).await);
        (id, ctx, hangs)
    }

    /// Nobody can fill the memory with what a module has to change back, however
    /// small it's going to be.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_to_be_changed_back_has_no_more_room() {
        let mut most = 0;
        // On a busy machine Bob may have given Ann up by then, and waits for nothing.
        for _ in 0..9 {
            let dir = tempfile::tempdir().unwrap();
            let [ann, bob] = two(dir.path()).await;
            let from = dir.path().join("small");
            let (id, ctx, _hangs) = small_ones(&ann, &bob, &from).await;
            let held = |t: &mut Transfer| (t.line.unpacked.len() as u64) << 20;
            for at in 1..40 {
                let packed = Packed {
                    at: (at, 1),
                    // It's waited for.
                    by: vec!["late".into()],
                    data: vec![7; 1 << 20],
                };
                bob.on_packed(&ctx, id, packed);
                let held = bob.with(&id, held).unwrap();
                assert!(held <= MOST + (1 << 20), "{held}");
                most = most.max(held);
            }
            if most > 1 << 20 {
                return;
            }
        }
        panic!("it took no more than {most}");
    }

    /// Bob's word that he'd rather have some over another path may come when that one has ended, and
    /// he waits for them on the first again. He gets them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_asked_for_elsewhere_too_late_comes_after_all() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let limit = |upload| RateLimits {
            upload,
            ..RateLimits::default()
        };
        ann.set_rate_limits(limit(Some(400_000)));
        let from = dir.path().join("from/file");
        let id = send(&ann, &bob, &from, &dir.path().join("got")).await;
        let waits = || {
            let st = ann.inner.st.lock().unwrap();
            let s = st.sessions(&bob.peer_id()).first()?;
            Some(s.asked.waiting(&id, 999).0).filter(|all| !all.is_empty())
        };
        assert!(happens(|| waits().is_some()).await);
        let over = SessCtx {
            peer: bob.peer_id(),
            sid: u64::MAX,
            ctl: Ctl::new().0,
            asked: Arc::default(),
            feats: Arc::default(),
            probe_ack: Arc::default(),
        };
        ann.on_get(&over, id, waits().unwrap()).unwrap();
        // Of a page that there isn't nothing would ever come.
        ann.on_get_list(&over, id, 0).unwrap();
        assert!(ann.on_get_list(&over, id, 1).is_err());
        ann.set_rate_limits(limit(None));
        until(&bob, id, |s| *s == Status::Completed).await;
    }

    /// Whatever they call them: two folders whose names differ only in capitals both have a place.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn folders_that_differ_only_in_capitals() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = ["A", "b"].map(|name| dir.path().join(name));
        for (n, folder) in from.iter().enumerate() {
            std::fs::create_dir(folder).unwrap();
            std::fs::write(folder.join("1"), [n as u8]).unwrap();
        }
        let sent = ann.send(bob.peer_id(), from.to_vec(), SendOptions::default());
        let id = sent.await.unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        let theirs = |t: &mut Transfer| {
            let mut list = List::new(dir.path().join("list")).unwrap();
            for of in t.list.as_ref().unwrap().some(0..2, 2).unwrap() {
                let mut entry = of.entry;
                entry.path = entry.path.replace('b', "a");
                list.push(entry).unwrap();
            }
            list.save().unwrap();
            t.list = Some(list);
        };
        bob.with(&id, theirs).unwrap();
        bob.accept(id, AcceptOptions::default()).unwrap();
        until(&bob, id, |s| *s == Status::Completed).await;
        for (n, name) in ["A/1", "a/1"].iter().enumerate() {
            let at = dir.path().join("bob/got").join(name);
            assert_eq!(std::fs::read(at).unwrap(), [n as u8]);
        }
    }

    /// A folder is gone, and back without one of its files by the time that's asked about again. The
    /// others come.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_back_but_for_one_file_comes() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let [from, away, large] = ["few", "away", "large"].map(|name| dir.path().join(name));
        std::fs::create_dir(&from).unwrap();
        for n in 0..3u8 {
            std::fs::write(from.join(n.to_string()), [n]).unwrap();
        }
        // It goes on meanwhile.
        std::fs::write(&large, noise(2_000_000)).unwrap();
        let options = SendOptions::default();
        let sent = ann.send(bob.peer_id(), vec![from.clone(), large], options);
        let id = sent.await.unwrap();
        ann.set_transfer_rate_limit(id, Some(100_000)).unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        std::fs::rename(&from, &away).unwrap();
        bob.accept(id, AcceptOptions::default()).unwrap();
        let holds = |t: &mut Transfer| t.get.holds();
        assert!(happens(|| bob.with(&id, holds) == Some(3)).await);
        std::fs::rename(&away, &from).unwrap();
        std::fs::remove_file(from.join("0")).unwrap();
        let first = Region {
            files: 0..1,
            bytes: 0..1,
        };
        let what = What::Cuts(first);
        let asks = ServeReq { id, what };
        ann.serve(bob.peer_id(), asks, &Asked::default()).await;
        ann.set_transfer_rate_limit(id, None).unwrap();
        let placed = |t: &mut Transfer| (t.get.files(), t.get.holds());
        assert!(happens(|| bob.with(&id, placed) == Some((3, 1))).await);
    }

    /// A page of the list with a file of a byte.
    fn page(dir: &Path, name: &str) -> Vec<u8> {
        let mut list = List::new(dir.join(name)).unwrap();
        let entry = Entry {
            path: name.into(),
            size: 1,
            mtime: None,
            mode: None,
        };
        list.push(entry).unwrap();
        list.save().unwrap();
        list.raw(0).unwrap().unwrap()
    }

    /// Ann offers one file, and says that her list has another page. Bob takes that file, but then more
    /// are in the list: he said yes to none of those, so it's over.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nothing_comes_that_was_not_offered() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = dir.path().join("a");
        std::fs::write(&from, "1").unwrap();
        let sent = ann.send(bob.peer_id(), vec![from], SendOptions::default());
        let id = sent.await.unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        let ctx = told(&ann, &bob, id, &[], 0).await;
        ann.pause(id).unwrap();
        let paused = |t: &mut Transfer| t.rec.deal.theirs.waits.any();
        assert!(happens(|| bob.with(&id, paused) == Some(true)).await);
        let asked = |t: &mut Transfer| {
            t.pages = 2;
            t.page_from = Some((u64::MAX, tokio::time::Instant::now()));
        };
        bob.with(&id, asked).unwrap();
        let only = AcceptOptions {
            files: Some(std::iter::once(0..1).collect()),
            ..Default::default()
        };
        bob.accept(id, only).unwrap();
        bob.on_list(&ctx, id, 1, page(dir.path(), "b"));
        let its = bob.transfer(&id).unwrap();
        let Status::Cancelled { by_local, reason } = its.status else {
            panic!("{:?}", its.status);
        };
        assert!(by_local && reason.contains("more than they offered"));
    }

    /// Bob doesn't want what came of it, and takes it off his list while a file of it is on its way to
    /// its place. That has to be deleted once it's there, so it isn't forgotten before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_still_moved_is_not_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let to = dir.path().join("b");
        let hangs = Hangs::new(&to);
        let id = send(&ann, &bob, &dir.path().join("a"), &to).await;
        let moves = |on| bob.with(&id, |t| t.keeping = on);
        moves(true);
        bob.cancel(id, true).unwrap();
        bob.remove(id).unwrap();
        let settled = |t: &mut Transfer| t.rec.deal.settled();
        assert!(happens(|| bob.with(&id, settled) == Some(true)).await);
        moves(false);
        bob.is_kept(&id);
        assert!(bob.with(&id, |_| ()).is_none());
        drop(hangs);
    }

    /// Bob got something from Ann and took it off his list. She was set back to a time before that, and
    /// offers it once more: Bob knows how it ended, and doesn't begin it anew.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_was_received_is_not_begun_anew() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let id = send(&ann, &bob, &dir.path().join("a"), &dir.path().join("b")).await;
        until(&bob, id, |s| *s == Status::Completed).await;
        bob.remove(id).unwrap();
        assert!(happens(|| bob.with(&id, |_| ()).is_none()).await);
        let ctx = told(&ann, &bob, id, &[], 0).await;
        // They weren't connected in between.
        bob.inner.st.lock().unwrap().over.clear();
        let offer = Offer {
            said: Deal::give().mine,
            note: None,
            share: None,
            pages: 1,
            page: page(dir.path(), "a"),
        };
        bob.on_offer(&ctx, id, offer).unwrap();
        assert!(bob.with(&id, |_| ()).is_none());
    }

    /// A page may come twice, or late, by another session than the last that was asked for it: the list
    /// that's shown to Bob still doesn't get longer than Ann said it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_list_that_is_all_there_stays_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = dir.path().join("a");
        std::fs::write(&from, "1").unwrap();
        let sent = ann.send(bob.peer_id(), vec![from], SendOptions::default());
        let id = sent.await.unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        let ctx = told(&ann, &bob, id, &[], 0).await;
        let page = |name: &str| page(dir.path(), name);
        let asked = |t: &mut Transfer| {
            t.pages = 2;
            (t.rec.files, t.rec.bytes) = (2, 2);
            t.page_from = Some((u64::MAX, tokio::time::Instant::now()));
        };
        bob.with(&id, asked).unwrap();
        bob.on_list(&ctx, id, 1, page("b"));
        bob.on_list(&ctx, id, 2, page("c"));
        let files = |t: &mut Transfer| t.list.as_ref().map(List::files);
        assert_eq!(bob.with(&id, files).flatten(), Some(2));
    }

    /// While Ann looks what's in some files their folder goes away: she doesn't say of any of them
    /// that it's gone, and what's in it too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_folder_that_goes_while_it_is_read_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = dir.path().join("few");
        std::fs::create_dir(&from).unwrap();
        for n in 0..2u8 {
            std::fs::write(from.join(n.to_string()), [n]).unwrap();
        }
        let sent = ann.send(bob.peer_id(), vec![from.clone()], SendOptions::default());
        let id = sent.await.unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        let hangs = Hangs::new(&from.join("1"));
        bob.accept(id, AcceptOptions::default()).unwrap();
        assert!(happens(|| ann.with(&id, |t| t.is_moving()) == Some(true)).await);
        let (files, bytes) = (0..2, 0..2);
        let what = What::Cuts(Region { files, bytes });
        let (node, bob) = (ann.clone(), bob.peer_id());
        let asks = ServeReq { id, what };
        let says = async move { node.serve(bob, asks, &Asked::default()).await };
        let says = tokio::spawn(says);
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::fs::rename(&from, dir.path().join("away")).unwrap();
        drop(hangs);
        let said = says.await.unwrap().said;
        let [Msg::Cuts { cuts, not, .. }] = &said[..] else {
            panic!("{said:?}");
        };
        assert_eq!((cuts.len(), &not[0].files), (0, &(0..2)));
    }

    /// Without her list Ann can't say what's in her files, however often Bob asks: it's over, and she
    /// sees why.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nothing_comes_without_its_list() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = dir.path().join("file");
        std::fs::write(&from, noise(99)).unwrap();
        let sent = ann.send(bob.peer_id(), vec![from], SendOptions::default());
        let id = sent.await.unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        let at = ann.inner.store.list(&id);
        let damaged = List::open(at.clone(), Some(1)).unwrap();
        ann.with(&id, |t| t.list = Some(damaged)).unwrap();
        std::fs::write(at, "").unwrap();
        bob.accept(id, AcceptOptions::default()).unwrap();
        for node in [&bob, &ann] {
            until(node, id, |s| s.is_final() && *s != Status::Completed).await;
        }
        let why = ann.with(&id, |t| t.rec.why.clone()).flatten();
        assert!(why.unwrap().starts_with("The list of its files"));
    }

    /// Only for a while, that's no reason to give up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn it_waits_for_its_list() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = dir.path().join("file");
        std::fs::write(&from, noise(99)).unwrap();
        let sent = ann.send(bob.peer_id(), vec![from], SendOptions::default());
        let id = sent.await.unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        let (at, away) = (ann.inner.store.list(&id), dir.path().join("away"));
        // Another one, that remembers no page.
        let list = List::open(at.clone(), Some(1)).unwrap();
        ann.with(&id, |t| t.list = Some(list)).unwrap();
        std::fs::rename(&at, &away).unwrap();
        std::fs::create_dir(&at).unwrap();
        bob.accept(id, AcceptOptions::default()).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!ann.transfer(&id).unwrap().status.is_final());
        std::fs::remove_dir(&at).unwrap();
        std::fs::rename(&away, &at).unwrap();
        for node in [&bob, &ann] {
            until(node, id, |s| *s == Status::Completed).await;
        }
    }

    /// Ann can't read her list when Bob comes, so she can't say what she has for him. As soon as she
    /// can he's asked, and not only when they connect the next time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_offer_that_could_not_be_said_is_said_later() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = dir.path().join("file");
        std::fs::write(&from, noise(99)).unwrap();
        bob.block_peer(ann.peer_id(), true).unwrap();
        let sent = ann.send(bob.peer_id(), vec![from], SendOptions::default());
        let id = sent.await.unwrap();
        let (at, away) = (ann.inner.store.list(&id), dir.path().join("away"));
        std::fs::rename(&at, &away).unwrap();
        bob.block_peer(ann.peer_id(), false).unwrap();
        let on = || {
            let st = ann.inner.st.lock().unwrap();
            let said = st.sessions(&bob.peer_id()).iter();
            let mut said = said.filter(|s| s.feats.said_hello());
            said.next().map(|s| s.id)
        };
        assert!(happens(|| on().is_some()).await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let session = on();
        assert!(session.is_some() && bob.transfer(&id).is_none());
        std::fs::rename(&away, &at).unwrap();
        until(&bob, id, |s| *s == Status::AwaitingDecision).await;
        assert_eq!(on(), session);
    }

    /// A limit counts that's set while what's sent is looked for. But what was cancelled then
    /// stays so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_limit_can_be_set_while_files_are_looked_for() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path()).await;
        let from = dir.path().join("net");
        std::fs::create_dir(&from).unwrap();
        std::fs::write(from.join("one"), "1").unwrap();
        for cancelled in [false, true] {
            let hangs = Hangs::new(&disk::listed(&from));
            let options = SendOptions::default();
            let sent = ann.start_send(bob.peer_id(), vec![from.clone()], options);
            let id = sent.await.unwrap();
            if cancelled {
                ann.cancel(id, false).unwrap();
            }
            ann.set_transfer_rate_limit(id, Some(7_000)).unwrap();
            drop(hangs);
            if cancelled {
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(bob.transfers().len(), 1);
                assert!(ann.transfer(&id).unwrap().status.is_final());
            } else {
                until(&bob, id, |s| *s == Status::AwaitingDecision).await;
            }
            assert_eq!(ann.transfer(&id).unwrap().rate_limit, Some(7_000));
        }
    }
}

#[cfg(kani)]
pub(super) mod known {
    use super::*;
    use crate::engine::whole::{anything, elapsed, now};

    /// One that was asked for of someone, if any.
    pub fn asked(at: Option<u64>) -> OnTheWay {
        let len = kani::any_where(|n| *n <= 1 << 50);
        let of = || InFlight {
            at: now(),
            due: now(),
            waited: elapsed(&now()),
            sess: kani::any(),
            len,
            ..anything()
        };
        let one = at.map(|at| (at, of()));
        OnTheWay {
            all: HashMap::of([one, None, None]),
            bytes: if at.is_some() { len } else { 0 },
            back: Back::default(),
        }
    }

    /// Up to two that were.
    pub fn two(at: [Option<u64>; 2]) -> OnTheWay {
        kani::assume(at[0].is_none() || at[0] != at[1]);
        let [mut a, mut b] = at.map(asked);
        let bytes = a.bytes + b.bytes;
        let [a, b] = [&mut a, &mut b].map(|one| std::mem::take(&mut one.all).drain().next());
        OnTheWay {
            all: HashMap::of([a, b, None]),
            bytes,
            back: Back::default(),
        }
    }

    /// One that's being changed back, if any.
    pub fn line(unpacked: Option<u64>) -> Line {
        let here = kani::any_where(|n| *n <= 1 << 50);
        let len = kani::any_where(|n| *n <= here);
        Line {
            waits: VecDeque::new(),
            at_work: kani::any_where(|n| 0 < *n && *n <= WRITES),
            here,
            count: kani::any_where(|n| 1 < *n && *n <= 1 << 30),
            unpacked: HashMap::of([unpacked.map(|at| (at, len)), None, None]),
            packed: VecDeque::new(),
            unpacking: kani::any_where(|n| *n <= WRITES),
            goes: watch::Sender::default(),
        }
    }

    /// This one waits to be written.
    pub fn waits(it: &mut Line, w: Write) {
        it.waits.push_back(Came {
            from: None,
            expected: vec![(w.piece.at, w.piece.len, vec![w])],
            data: Vec::new(),
        });
    }

    /// Some were written: what's next.
    pub fn wrote(it: &mut Line) -> Option<Came> {
        it.wrote(0, kani::any_where(|n| *n <= 1))
    }

    /// What waits to be written.
    pub fn waiting(it: &Line) -> Option<&Came> {
        it.waits.front()
    }

    pub fn goes() -> Goes {
        watch::Sender::default().subscribe()
    }

    pub fn is_asked(it: &OnTheWay, at: u64) -> bool {
        it.all.contains_key(&at)
    }

    pub fn is_idle(it: &Line) -> bool {
        it.unpacked.is_empty()
    }

    pub fn is_unpacked(it: &Line, at: u64) -> bool {
        it.unpacked.contains_key(&at)
    }

    /// What there is of all, with one that has so much.
    pub fn full(its: u64) -> Full {
        Full {
            bytes: kani::any_where(|n| its <= *n && *n <= 1 << 60),
            at_work: kani::any(),
            among: kani::any(),
        }
    }
}
