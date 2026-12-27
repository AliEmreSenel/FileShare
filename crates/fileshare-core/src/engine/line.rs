//! What was asked for of a transfer, and what came until it's written. Each has a
//! line of its own: a disk that hangs or a slow module holds up no other transfer,
//! not even one from the same device. As who reads what comes never waits for them,
//! no more is asked for than there's room for, and what nobody asked for is left
//! out if there's none.

use super::{change::Packed, InFlight, Node, State, Transfer, Wrote};
use crate::{id::PeerId, manifest::TransferId, store::Status, wire::Role, Result};
use std::collections::{hash_map, HashMap, VecDeque};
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
    /// How many bytes that is, together with what's `unpacked`.
    here: u64,
    /// Chunks that modules have to change back first, and how much they take up.
    pub unpacked: HashMap<(u32, u64), u64>,
    packed: VecDeque<Packed>,
    /// How many of them are being changed back.
    unpacking: usize,
    /// Gone once nobody waits for those any more.
    goes: watch::Sender<()>,
}

/// Chunks that were asked for, until they come.
#[derive(Default)]
pub(super) struct OnTheWay {
    all: HashMap<(u32, u64), InFlight>,
    bytes: u64,
    /// How much of it was given up, by whom it was asked of, and not yet given
    /// back to the limits.
    back: HashMap<PeerId, u64>,
}

impl std::ops::Deref for OnTheWay {
    type Target = HashMap<(u32, u64), InFlight>;
    fn deref(&self) -> &Self::Target {
        &self.all
    }
}

impl<'a> IntoIterator for &'a OnTheWay {
    type Item = (&'a (u32, u64), &'a InFlight);
    type IntoIter = hash_map::Iter<'a, (u32, u64), InFlight>;
    fn into_iter(self) -> Self::IntoIter {
        self.all.iter()
    }
}

impl OnTheWay {
    pub fn insert(&mut self, chunk: (u32, u64), of: InFlight) {
        self.bytes += of.len;
        let before = self.all.insert(chunk, of);
        self.bytes -= before.map_or(0, |of| of.len);
    }

    /// It came, or isn't wanted any more. Whether it had been asked for.
    pub fn remove(&mut self, chunk: &(u32, u64)) -> bool {
        let of = self.all.remove(chunk);
        self.bytes -= of.as_ref().map_or(0, |of| of.len);
        of.is_some()
    }

    /// None of it is wanted now.
    pub fn clear(&mut self) {
        self.gives_up(|_, _| true);
    }

    /// Those don't come: they may be asked for again.
    pub fn gives_up(&mut self, mut which: impl FnMut(&(u32, u64), &InFlight) -> bool) {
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
    pub fn given_up(&mut self) -> HashMap<PeerId, u64> {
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

/// Chunks that came together, one after the other in `data`, and where to write
/// those that are wanted.
pub(super) struct Came {
    pub from: Option<PeerId>,
    pub expected: Vec<Expected>,
    pub data: Vec<u8>,
}

/// Which file, how long, and where to if it's wanted.
pub(super) type Expected = (u32, usize, Result<Option<super::Write>>);

impl Line {
    /// How many bytes of it are here.
    pub fn here(&self) -> u64 {
        self.here
    }

    /// If it's to be written now, that's what comes back.
    pub fn add(&mut self, came: Came, all: &Full) -> Option<Came> {
        self.here += came.data.len() as u64;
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

    /// One was written. What to write next.
    fn wrote(&mut self, size: u64) -> Option<Came> {
        self.here -= size;
        let next = self.waits.pop_front();
        self.at_work -= usize::from(next.is_none());
        next
    }

    /// A chunk that takes up `size`. If someone has to begin with changing it back,
    /// it's until what comes back here is over.
    pub fn unpack(&mut self, packed: Packed, size: u64) -> Option<watch::Receiver<()>> {
        self.here += size;
        self.unpacked.insert(packed.at(), size);
        self.packed.push_back(packed);
        (self.unpacking < WRITES).then(|| {
            self.unpacking += 1;
            self.goes.subscribe()
        })
    }

    #[cfg(all(test, target_os = "linux"))]
    pub fn is_unpacking(&self) -> bool {
        self.unpacking > 0
    }

    /// The next one of them.
    pub fn next_packed(&mut self, goes: &watch::Receiver<()>) -> Option<Packed> {
        goes.has_changed().ok()?;
        let next = self.packed.pop_front();
        self.unpacking -= usize::from(next.is_none());
        next
    }

    /// It's changed back, or can't be. Whether someone waits for it.
    pub fn is_unpacked(&mut self, chunk: &(u32, u64), goes: &watch::Receiver<()>) -> bool {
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
            let gets = t.rec.role == Role::Receiver && t.rec.status == Status::Active;
            all.among += u64::from(gets && !t.local_paused());
        }
        all
    }
}

impl Transfer {
    /// How many bytes of it were asked for, or are here and not written yet.
    pub(super) fn load(&self) -> u64 {
        self.inflight.bytes + self.line.here
    }

    /// Whether it's on its way, or here and not written yet.
    pub(super) fn comes(&self, chunk: &(u32, u64)) -> bool {
        self.inflight.contains_key(chunk)
            || self.writing.contains(chunk)
            || self.line.unpacked.contains_key(chunk)
    }

    /// The chunks that do.
    pub(super) fn coming(&self) -> impl Iterator<Item = &(u32, u64)> {
        let here = self.writing.iter().chain(self.line.unpacked.keys());
        self.inflight.keys().chain(here)
    }

    /// Nothing more is to be written of it, but for what's being written.
    pub(super) fn stops(&mut self) {
        self.inflight.clear();
        self.line.goes = watch::Sender::default();
        self.line.packed.clear();
        self.line.unpacking = 0;
        self.line.here -= self.line.unpacked.drain().map(|(_, len)| len).sum::<u64>();
        for came in std::mem::take(&mut self.line.waits) {
            self.line.here -= came.data.len() as u64;
            let wanted = came.expected.iter().filter_map(|(.., w)| w.as_ref().ok());
            for w in wanted.flatten() {
                self.writing.remove(&(w.file, w.what.index));
            }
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
            let write = |(file, len, expected)| {
                let chunk = rest.split_off(..len).unwrap_or_default();
                (file, node.write(expected, chunk))
            };
            let wrote: Vec<(u32, Wrote)> = expected.into_iter().map(write).collect();
            let size = data.len() as u64;
            node.then(("wrote", id, wrote), move |node, (_, id, wrote)| {
                let next = node.with(&id, |t| t.line.wrote(size)).flatten();
                if let Some(next) = next {
                    node.write_out(id, next);
                }
                if node.wrote(id, from, wrote) {
                    node.pump_of(&id);
                }
            });
        });
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::manifest::MAX_CHUNK_SIZE;

    const CHUNK: u64 = MAX_CHUNK_SIZE as u64;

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
            disk::{self, Hangs},
            AcceptOptions, Folder, NodeBuilder, NodeConfig, SendOptions, SessCtx,
        },
        store::Status,
        transport::MemNetwork,
        wire::OneOf,
        Identity,
    };
    use std::{path::Path, sync::Arc, time::Duration};

    /// Ann and Bob, in two folders.
    async fn two(dir: &Path, tick: Duration) -> [Node; 2] {
        let (net, found) = (MemNetwork::new(), MemDiscovery::default());
        let start = |name: &'static str| {
            let at = dir.join(name);
            let mut cfg = NodeConfig::new(at.join("state"), at.join("got"));
            (cfg.cut, cfg.together) = (How::Each(16 << 10), 1);
            cfg.tick = tick;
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

    /// A file in this folder, that goes into the one of that name there.
    async fn send(from: &Node, to: &Node, what: &Path, into: &Path) -> TransferId {
        std::fs::create_dir_all(what.parent().unwrap()).unwrap();
        std::fs::create_dir_all(into).unwrap();
        let bytes = (0..2_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8);
        std::fs::write(what, Vec::from_iter(bytes)).unwrap();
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

    /// A disk that hangs, there or here, holds up only what goes to it or comes
    /// from it: not what else the same two send each other, nor that it's
    /// stopped. And nothing is sent twice for that.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_disk_that_hangs_holds_up_only_its_transfers() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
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
            let came = |id: &TransferId| {
                let st = bob.inner.st.lock().unwrap();
                (st.transfers.get(id).unwrap().raw_bytes, 2_000_000)
            };
            for id in &slow {
                let (came, all) = came(id);
                assert!(came < all, "{came}");
                assert_eq!(bob.transfer(id).unwrap().status, Status::Active);
            }
            ann.cancel(slow[2], "enough").unwrap();
            until(&bob, slow[2], |s| s.is_terminal()).await;
            drop(hangs);
            for id in &slow[..2] {
                until(&bob, *id, complete).await;
                let (came, all) = came(id);
                assert!(came < all * 11 / 10, "{came}");
            }
        }
    }

    /// However many go to a disk that hangs, only so much waits for it, and it's
    /// all as before once it answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_waits_for_a_disk_has_a_limit() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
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
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
        let at = |name: &str| dir.path().join(name);
        let limits = |upload, download| crate::store::RateLimits { upload, download };
        for (up, down) in [(Some(500_000), None), (None, Some(500_000))] {
            let hangs = Hangs::new(&at("net"));
            ann.set_rate_limits(limits(up, None));
            bob.set_rate_limits(limits(None, down));
            for n in 0..3 {
                send(&ann, &bob, &at("net").join(format!("{n}")), &at("got")).await;
            }
            let began = std::time::Instant::now();
            let quick = send(&ann, &bob, &at("a/quick"), &at("there")).await;
            let some = || bob.with(&quick, |t| t.raw_bytes > 0) == Some(true);
            assert!(happens(some).await);
            let first = began.elapsed().as_secs_f64();
            until(&bob, quick, |s| *s == Status::Completed).await;
            let took = began.elapsed().as_secs_f64();
            // Half a megabyte may go at once.
            assert!(first < 2.5 && took < 5.3, "{up:?} {first:.1} {took:.1}");
            for node in [&ann, &bob] {
                node.set_rate_limits(limits(None, None));
                let all = node.transfers().into_iter().map(|t| t.id);
                all.for_each(|id| _ = node.cancel(id, "enough"));
            }
            drop(hangs);
        }
    }

    /// Nor what was asked for of one that's over before it came.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_never_came_uses_up_no_limit() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
        let at = |name: &str| dir.path().join(name);
        let _hangs = Hangs::new(&at("net"));
        // One chunk takes 8 seconds.
        bob.set_rate_limits(crate::store::RateLimits {
            download: Some(2_000),
            ..Default::default()
        });
        for how in ["cancel", "remove", "pause"] {
            let id = send(&ann, &bob, &at("net/slow"), &at("got")).await;
            let asked = || bob.with(&id, |t| !t.inflight.is_empty()) == Some(true);
            assert!(happens(asked).await);
            match how {
                "pause" => bob.pause(id).unwrap(),
                _ => bob.cancel(id, "enough").unwrap(),
            }
            if how == "remove" {
                bob.remove(id).unwrap();
            }
            let began = std::time::Instant::now();
            let quick = send(&ann, &bob, &at("a/quick"), &at("there")).await;
            let some = || bob.with(&quick, |t| t.raw_bytes > 0) == Some(true);
            assert!(happens(some).await);
            assert!(began.elapsed() < Duration::from_secs(3), "{how}");
            bob.cancel(quick, "enough").unwrap();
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
                until: now,
                due: now,
                waited: Duration::ZERO,
                who: who[n],
                sess: 0,
                len,
            };
            all.insert((0, len), of);
        }
        assert!(all.remove(&(0, 1)));
        all.gives_up(|chunk, _| *chunk == (0, 20));
        assert_eq!(all.given_up(), [(who[1], 20)].into());
        all.clear();
        assert_eq!(all.given_up(), [(who[0], 300), (who[1], 4000)].into());
        assert_eq!((all.bytes, all.given_up().len()), (0, 0));
    }

    /// 40 files of a byte that Ann sends to Bob, who asks for them. They don't come,
    /// but he can be told more on the session.
    async fn small_ones(ann: &Node, bob: &Node, from: &Path) -> (TransferId, SessCtx, Hangs) {
        std::fs::create_dir(from).unwrap();
        for n in 0..40u8 {
            std::fs::write(from.join(n.to_string()), [n]).unwrap();
        }
        let sent = ann.send(bob.peer_id(), vec![from.into()], SendOptions::default());
        let id = sent.await.unwrap();
        until(bob, id, |s| *s == Status::AwaitingDecision).await;
        let hangs = Hangs::new(from);
        bob.accept(id, AcceptOptions::default()).unwrap();
        until(bob, id, |s| *s == Status::Active).await;
        let st = bob.inner.st.lock().unwrap();
        let s = &st.sessions[&ann.peer_id()][0];
        let ctx = SessCtx {
            peer: ann.peer_id(),
            sid: s.id,
            ctl: s.ctl.clone(),
            asked: s.asked.clone(),
            feats: s.feats.clone(),
            probe_ack: s.probe_ack.clone(),
        };
        (id, ctx, hangs)
    }

    /// Who's asked twice may answer twice, also at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_same_can_come_twice() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
        let from = dir.path().join("small");
        let (id, ctx, _hangs) = small_ones(&ann, &bob, &from).await;
        let file = bob.transfer(&id).unwrap().files[7].clone();
        let data = std::fs::read(dir.path().join(&file.path)).unwrap();
        let one = OneOf {
            file: 7,
            index: 0,
            len: 1,
        };
        bob.on_chunks(&ctx, id, vec![one; 50], data.repeat(50), 50, None);
        let done = || bob.transfer(&id).unwrap().files[7].complete;
        assert!(happens(done).await);
        assert_eq!(bob.transfer(&id).unwrap().bytes_done, 1);
        let load = |t: &mut Transfer| t.load();
        assert_eq!(bob.with(&id, load), Some(39));
    }

    /// Nobody can fill the memory with what a module has to change back, however
    /// small it's going to be.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_to_be_changed_back_has_no_more_room() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
        let from = dir.path().join("small");
        let (id, ctx, _hangs) = small_ones(&ann, &bob, &from).await;
        let held = |t: &mut Transfer| (t.line.unpacked.len() as u64) << 20;
        for file in 0..40 {
            let packed = Packed {
                file,
                index: 0,
                by: vec!["nothing".into()],
                data: vec![7; 1 << 20],
            };
            bob.on_packed(&ctx, id, packed);
            let held = bob.with(&id, held).unwrap();
            assert!(held <= MOST + (1 << 20), "{held}");
        }
        assert!(bob.with(&id, held) > Some(1 << 20));
    }

    /// A limit counts that's set while what's sent is looked for after a restart. But
    /// what was cancelled then stays so.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_limit_can_be_set_while_files_are_looked_for() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
        let from = dir.path().join("net");
        std::fs::create_dir(&from).unwrap();
        std::fs::write(from.join("one"), "1").unwrap();
        for cancelled in [false, true] {
            let options = SendOptions::default();
            let pending = ann.pending_send(bob.peer_id(), vec![from.clone()], options);
            let id = pending.id;
            ann.inner.store.save_pending_send(&pending).unwrap();
            let hangs = Hangs::new(&disk::listed(&from));
            ann.resume_pending_sends();
            tokio::time::sleep(Duration::from_millis(200)).await;
            if cancelled {
                ann.cancel(id, "enough").unwrap();
            }
            let set = ann.set_transfer_rate_limit(id, Some(7_000));
            assert_eq!(set.is_err(), cancelled);
            drop(hangs);
            if !cancelled {
                until(&bob, id, |s| *s == Status::AwaitingDecision).await;
                assert_eq!(ann.transfer(&id).unwrap().rate_limit, Some(7_000));
            }
            assert!(ann.inner.store.load_pending_sends().unwrap().is_empty());
        }
    }

    /// What's here is read again for each drive on its own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_drive_that_hangs_holds_up_no_other_check() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_millis(25)).await;
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("net.drive"), "").unwrap();
        ann.set_rate_limits(crate::store::RateLimits {
            upload: Some(100_000),
            ..Default::default()
        });
        let mut ids = Vec::new();
        for to in ["net", "here"] {
            let id = send(&ann, &bob, &at("a").join(to), &at(to)).await;
            let some = || bob.with(&id, |t| t.raw_bytes > 0) == Some(true);
            assert!(happens(some).await);
            ids.push(id);
        }
        let _hangs = Hangs::new(&at("net"));
        for id in &ids {
            bob.with(id, |t| _ = t.checking.insert(0));
        }
        bob.recheck(None);
        let checked = |id: &TransferId| bob.with(id, |t| t.checking.is_empty()) == Some(true);
        assert!(happens(|| checked(&ids[1])).await);
        assert!(!checked(&ids[0]));
    }

    /// One that's busy is looked at as soon as it isn't, and the others only when
    /// it's time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn only_who_was_busy_is_looked_at_again() {
        let dir = tempfile::tempdir().unwrap();
        let [ann, bob] = two(dir.path(), Duration::from_secs(3600)).await;
        let hangs = Hangs::new(&dir.path().join("got"));
        let mut ids = Vec::new();
        for n in ["1", "2"] {
            let what = dir.path().join("a").join(n);
            ids.push(send(&ann, &bob, &what, &dir.path().join("got")).await);
        }
        for (id, busy) in ids.iter().zip([true, false]) {
            let away = || Folder::Unknown("it's away".into());
            bob.with(id, |t| (t.folder, t.finishing) = (away(), busy));
        }
        let looks = || Vec::from_iter(bob.missing().into_iter().map(|(id, _)| id));
        let both = looks();
        assert_eq!(both.len(), 2);
        bob.inner.st.lock().unwrap().looking.clear();
        bob.look_for(ids[0]);
        assert!(happens(|| bob.with(&ids[0], |t| t.look_next) == Some(true)).await);
        assert!(looks().is_empty());
        bob.with(&ids[0], |t| t.finishing = false);
        assert_eq!(looks(), [ids[0]]);
        bob.inner.st.lock().unwrap().looking.clear();
        assert!(looks().is_empty());
        drop(hangs);
    }
}
