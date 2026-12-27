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

#[derive(Default)]
pub(super) struct Line {
    pub waits: VecDeque<Came>,
    /// How many are being written.
    at_work: usize,
    /// How many bytes that is, together with what's `unpacked`.
    here: u64,
    /// Chunks that modules have to change back first, and how long they are.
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
    /// How much of it was given up, and not yet given back to the limits.
    back: u64,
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
        self.all.clear();
        self.bytes = 0;
    }

    /// Those don't come: they may be asked for again.
    pub fn gives_up(&mut self, mut which: impl FnMut(&(u32, u64), &InFlight) -> bool) {
        let mut gone = 0;
        self.all.retain(|chunk, of| {
            let stays = !which(chunk, of);
            gone += if stays { 0 } else { of.len };
            stays
        });
        self.bytes -= gone;
        self.back += gone;
    }

    /// How many bytes that was since this was last asked.
    pub fn given_up(&mut self) -> u64 {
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

    /// Whether so much can come that nobody asked for.
    pub fn takes(&self, its: u64, size: u64) -> bool {
        size == 0 || its == 0 || size <= self.room(its)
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

    /// A chunk that's `len` long once it's changed back. If someone has to begin
    /// with that, it's until what comes back here is over.
    pub fn unpack(&mut self, packed: Packed, len: u64) -> Option<watch::Receiver<()>> {
        self.here += len;
        self.unpacked.insert(packed.at(), len);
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

    /// However many there are and whatever each may have as its share: together
    /// they never have more than there's room for, but for one chunk of each. Who
    /// has nothing can always ask for one.
    #[kani::proof]
    fn no_more_is_asked_for_than_there_is_room_for() {
        const CHUNK: u64 = MAX_CHUNK_SIZE as u64;
        let mut its: [u64; 3] = kani::any();
        kani::assume(its.iter().all(|n| *n <= 1 << 40));
        let all = |its: &[u64; 3]| its.iter().sum::<u64>();
        let fits =
            |its: &[u64; 3]| all(its) <= MOST + its.iter().map(|n| (*n).min(CHUNK)).sum::<u64>();
        kani::assume(fits(&its));
        let full = Full {
            bytes: all(&its),
            at_work: 0,
            among: kani::any::<u16>().into(),
        };
        let who: usize = kani::any_where(|n| *n < 3);
        let room = full.room(its[who]);
        assert!(room > 0 || its[who] > 0);
        // It asks for chunks until it has that much.
        let asks: u64 = kani::any();
        kani::assume(asks == 0 || room > 0 && asks < room + CHUNK);
        its[who] += asks;
        assert!(fits(&its));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{
        cdc::How,
        discovery::MemDiscovery,
        engine::{disk::Hangs, AcceptOptions, Folder, NodeBuilder, NodeConfig, SendOptions},
        store::Status,
        transport::MemNetwork,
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
