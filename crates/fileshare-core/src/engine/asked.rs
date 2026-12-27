//! What a device asked for over one connection, until it's sent.

use super::ServeReq;
use crate::manifest::TransferId;
use std::{
    collections::{HashSet, VecDeque},
    sync::Mutex,
    time::Duration,
};
use tokio::sync::Notify;

const FEW: usize = 4;

#[derive(Default)]
pub(super) struct Asked(Mutex<Queue>, Notify);

#[derive(Default)]
struct Queue {
    /// Of each transfer, in the order it was asked for.
    of: VecDeque<(TransferId, VecDeque<ServeReq>)>,
    all: HashSet<ServeReq>,
}

impl Asked {
    /// Add these, but for those that are waiting already, and as long as there
    /// are fewer than `most`. A few even so if there are none of a transfer: those
    /// of another may wait for a disk that hangs.
    pub fn add(&self, these: impl Iterator<Item = ServeReq>, most: usize) {
        let mut q = self.0.lock().unwrap();
        for req in these {
            let its = |q: &Queue| {
                q.of.iter()
                    .find(|of| of.0 == req.id)
                    .map_or(0, |of| of.1.len())
            };
            if q.all.len() >= most && its(&q) >= FEW {
                break;
            }
            if !q.all.insert(req) {
                continue;
            }
            match q.of.iter_mut().find(|(id, _)| *id == req.id) {
                Some((_, all)) => all.push_back(req),
                None => q.of.push_back((req.id, [req].into())),
            }
        }
        self.1.notify_one();
    }

    /// They would rather have these over another connection.
    pub fn withdraw(&self, these: impl Fn(&ServeReq) -> bool) {
        let mut q = self.0.lock().unwrap();
        q.all.retain(|req| !these(req));
        q.of.retain_mut(|(_, all)| {
            all.retain(|req| !these(req));
            !all.is_empty()
        });
    }

    /// What to send next. Transfers take turns, and one that has to `wait`
    /// holds up no other. If all do: how long, if there are any.
    pub fn next(
        &self,
        wait: impl Fn(&TransferId) -> Duration,
    ) -> std::result::Result<ServeReq, Option<Duration>> {
        // Not while it's locked: that may take others that wait for this.
        let ids: Vec<_> = self
            .0
            .lock()
            .unwrap()
            .of
            .iter()
            .map(|(id, _)| *id)
            .collect();
        let mut first: Option<Duration> = None;
        for id in ids {
            let wait = wait(&id);
            if !wait.is_zero() {
                first = Some(first.map_or(wait, |f| f.min(wait)));
                continue;
            }
            let mut q = self.0.lock().unwrap();
            let Some(at) = q.of.iter().position(|(of, _)| *of == id) else {
                continue; // withdrawn just now
            };
            let (_, mut all) = q.of.remove(at).unwrap();
            let req = all.pop_front().unwrap();
            q.all.remove(&req);
            if !all.is_empty() {
                q.of.push_back((id, all));
            }
            return Ok(req);
        }
        Err(first)
    }

    /// What waits next of a transfer, up to `most` of it, and how many there are.
    pub fn waiting(&self, id: &TransferId, most: usize) -> (Vec<ServeReq>, usize) {
        let q = self.0.lock().unwrap();
        let all = q.of.iter().find(|(of, _)| of == id).map(|(_, all)| all);
        all.map_or_else(Default::default, |all| {
            (all.iter().take(most).copied().collect(), all.len())
        })
    }

    /// Of these, those that still wait, to send them now.
    pub fn take(&self, mut these: Vec<ServeReq>) -> Vec<ServeReq> {
        let mut q = self.0.lock().unwrap();
        these.retain(|req| q.all.remove(req));
        let q = &mut *q;
        q.of.retain_mut(|(_, all)| {
            all.retain(|req| q.all.contains(req));
            !all.is_empty()
        });
        these
    }

    /// Until something was asked for since the last look.
    pub async fn more(&self) {
        self.1.notified().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some(of: u8, chunks: std::ops::Range<u64>) -> impl Iterator<Item = ServeReq> {
        let id = TransferId([of; 16]);
        chunks.map(move |index| ServeReq { id, file: 0, index })
    }

    fn all(asked: &Asked, slow: Option<u8>) -> Vec<(u8, u64)> {
        let wait = |id: &TransferId| Duration::from_secs((slow == Some(id.0[0])).into());
        let next = || asked.next(wait).ok().map(|req| (req.id.0[0], req.index));
        std::iter::from_fn(next).collect()
    }

    #[test]
    fn each_once_and_in_turn() {
        let asked = Asked::default();
        asked.add(some(1, 0..3), 9);
        asked.add(some(2, 0..2), 9);
        asked.add(some(1, 1..4), 9);
        assert_eq!(
            all(&asked, None),
            [(1, 0), (2, 0), (1, 1), (2, 1), (1, 2), (1, 3)]
        );
        assert_eq!(asked.next(|_| Duration::ZERO), Err(None));
        // Once sent it can be asked for again. There's always room for a few of
        // each.
        asked.add(some(1, 0..9), 5);
        asked.add(some(2, 0..9), 5);
        assert_eq!(asked.waiting(&TransferId([1; 16]), 9).1, 5);
        assert_eq!(asked.waiting(&TransferId([2; 16]), 9).1, FEW);
    }

    #[test]
    fn who_waits_holds_up_nobody() {
        let asked = Asked::default();
        asked.add(some(1, 0..2), 9);
        asked.add(some(2, 0..2), 9);
        assert_eq!(all(&asked, Some(1)), [(2, 0), (2, 1)]);
        let second = Duration::from_secs(1);
        assert_eq!(asked.next(|_| second), Err(Some(second)));
        assert_eq!(all(&asked, None), [(1, 0), (1, 1)]);
    }

    #[test]
    fn several_at_once() {
        let asked = Asked::default();
        asked.add(some(1, 0..5), 9);
        asked.add(some(2, 0..1), 9);
        let id = TransferId([1; 16]);
        let (first, waiting) = asked.waiting(&id, 3);
        assert_eq!((first.len(), waiting), (3, 5));
        asked.withdraw(|req| req.id == id && req.index == 1);
        let took = asked.take(first);
        assert_eq!(took, some(1, 0..3).step_by(2).collect::<Vec<_>>());
        assert_eq!(all(&asked, None), [(1, 3), (2, 0), (1, 4)]);
        assert_eq!(asked.waiting(&id, 3), (vec![], 0));
    }

    #[test]
    fn what_is_withdrawn_makes_room() {
        let asked = Asked::default();
        for _ in 0..5 {
            asked.add(some(1, 0..3), 3);
            asked.withdraw(|req| req.index < 2);
        }
        assert_eq!(asked.0.lock().unwrap().of[0].1.len(), 1);
        assert_eq!(all(&asked, None), [(1, 2)]);
    }
}
