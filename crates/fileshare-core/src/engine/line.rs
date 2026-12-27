//! What came of a transfer until it's written. Each has a line of its own: a disk
//! that hangs or a slow module holds up no other transfer, not even one from the
//! same device. As who reads what comes never waits for them, what's too much is
//! left out. That's asked for again, but someone who only sends what they were
//! asked for doesn't get there.

use super::{Node, State, Transfer, Wrote};
use crate::{
    id::PeerId,
    manifest::{TransferId, MAX_CHUNK_SIZE},
    Result,
};
use std::collections::{HashMap, VecDeque};

/// Messages of one transfer that are checked and written side by side, unless
/// that many are of all: each takes a thread.
const WRITES: usize = if cfg!(test) { 2 } else { 4 };
const WRITES_OF_ALL: usize = 64;
/// How many bytes may wait here of all transfers, and how many of each even so.
const MOST: u64 = 128 << 20;
const FEW: u64 = 4 * MAX_CHUNK_SIZE as u64;

#[derive(Default)]
pub(super) struct Line {
    pub waits: VecDeque<Came>,
    /// How many are being written.
    at_work: usize,
    /// How many bytes that is, together with what's `unpacked`.
    here: u64,
    /// Chunks that modules have to change back first.
    pub unpacked: HashMap<(u32, u64), u64>,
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

    /// Whether so much more may wait. `all`: what waits of all transfers, `most`:
    /// what's asked for of one at once.
    pub fn has_room(&self, size: u64, (all, _): (u64, usize), most: u64) -> bool {
        let its = self.here + size;
        its <= FEW || its <= most.saturating_mul(2) && all + size <= MOST
    }

    /// If it's to be written now, that's what comes back.
    pub fn add(&mut self, came: Came, (_, at_work): (u64, usize)) -> Option<Came> {
        self.here += came.data.len() as u64;
        let most = if at_work < WRITES_OF_ALL { WRITES } else { 1 };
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

    pub fn unpack(&mut self, chunk: (u32, u64), size: u64) {
        self.here += size;
        self.unpacked.insert(chunk, size);
    }

    /// Whether it was. It's changed back, or can't be.
    pub fn is_unpacked(&mut self, chunk: &(u32, u64)) -> bool {
        let size = self.unpacked.remove(chunk);
        self.here -= size.unwrap_or_default();
        size.is_some()
    }
}

impl State {
    /// How many bytes of all transfers wait here, and how many are being written.
    pub(super) fn here(&self) -> (u64, usize) {
        let lines = self.transfers.going().map(|t| &t.line);
        lines.fold((0, 0), |(all, at_work), l| {
            (all + l.here, at_work + l.at_work)
        })
    }

    /// How much of each transfer may be on its way: less if disks are too slow
    /// for what comes.
    pub(super) fn ahead(&self) -> u64 {
        match self.here().0 > MOST / 2 {
            true => FEW,
            false => u64::MAX,
        }
    }
}

impl Transfer {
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
