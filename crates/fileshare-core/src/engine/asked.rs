//! What a device asked for over one connection, until it's sent.

use super::ranges::Ranges;
use crate::{
    manifest::TransferId,
    wire::{At, Region},
    Error, Result,
};
use std::{
    collections::{HashSet, VecDeque},
    sync::Mutex,
    time::Duration,
};
use tokio::sync::Notify;

/// Of one transfer nobody asks for so much at once.
const MOST: usize = 1 << 14;

/// A page of the list of its files, what some of them are made of, or a piece.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum What {
    Page(u64),
    Cuts(Region),
    Piece(At),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct ServeReq {
    pub id: TransferId,
    pub what: What,
}

/// Those of one kind wait for each other. Finding out what some files are made of takes time in
/// which others can be sent, and more of the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Pages,
    Cuts,
    Pieces,
}

/// Of which transfer.
pub(super) type Of = (TransferId, Kind);

impl ServeReq {
    pub fn of(&self) -> Of {
        let kind = match self.what {
            What::Page(_) => Kind::Pages,
            What::Cuts(_) => Kind::Cuts,
            What::Piece(_) => Kind::Pieces,
        };
        (self.id, kind)
    }
}

#[derive(Default)]
pub(super) struct Asked(Mutex<Queue>, Notify);

#[derive(Default)]
struct Queue {
    /// In the order it was asked for.
    of: VecDeque<(Of, VecDeque<What>)>,
    all: HashSet<ServeReq>,
}

impl Queue {
    /// Without these. Which that were.
    fn remove(&mut self, these: impl Fn(&ServeReq) -> bool) -> Vec<ServeReq> {
        let gone: Vec<_> = self.all.extract_if(|req| these(req)).collect();
        let all = &self.all;
        self.of.retain_mut(|((id, _), its)| {
            let id = *id;
            its.retain(|what| {
                let what = what.clone();
                all.contains(&ServeReq { id, what })
            });
            !its.is_empty()
        });
        gone
    }
}

impl Asked {
    /// Add these, but for those that are waiting already. Whoever asks for more than anyone would
    /// is up to no good.
    pub fn add(&self, these: impl IntoIterator<Item = (TransferId, What)>) -> Result<()> {
        let mut q = self.0.lock().unwrap();
        let q = &mut *q;
        for (id, what) in these {
            let req = ServeReq { id, what };
            if q.all.contains(&req) {
                continue;
            }
            let of = req.of();
            // It's mostly the same as the last time.
            let at = q.of.iter().rposition(|(its, _)| *its == of);
            let at = at.unwrap_or_else(|| {
                q.of.push_back((of, VecDeque::new()));
                q.of.len() - 1
            });
            let its = &mut q.of[at].1;
            if its.len() >= MOST {
                return Err(Error::protocol("too much asked for at once"));
            }
            its.push_back(req.what.clone());
            q.all.insert(req);
        }
        self.1.notify_one();
        Ok(())
    }

    /// They would rather have these over another connection. Which of them were waiting here.
    pub fn withdraw(&self, these: impl Fn(&ServeReq) -> bool) -> Vec<ServeReq> {
        self.0.lock().unwrap().remove(these)
    }

    /// They have these pieces by now.
    pub fn not_these(&self, id: &TransferId, has: &Ranges) {
        self.withdraw(|req| match req.what {
            What::Piece((at, len)) => req.id == *id && has.has_all(at..at + u64::from(len)),
            _ => false,
        });
    }

    /// What to send next. Transfers take turns, and one that has to `wait` holds up no other. If
    /// all do: how long, if there are any.
    pub fn next(&self, wait: impl Fn(&Of) -> Duration) -> Result<ServeReq, Option<Duration>> {
        // Not while it's locked: that may take others that wait for this.
        let of: Vec<_> = {
            let q = self.0.lock().unwrap();
            q.of.iter().map(|(of, _)| *of).collect()
        };
        let mut first: Option<Duration> = None;
        for of in of {
            let wait = wait(&of);
            if !wait.is_zero() {
                first = Some(first.map_or(wait, |f| f.min(wait)));
                continue;
            }
            let mut q = self.0.lock().unwrap();
            let Some(at) = q.of.iter().position(|(its, _)| *its == of) else {
                continue; // withdrawn just now
            };
            let (_, mut all) = q.of.remove(at).unwrap();
            let what = all.pop_front().unwrap();
            let req = ServeReq { id: of.0, what };
            q.all.remove(&req);
            if !all.is_empty() {
                q.of.push_back((of, all));
            }
            return Ok(req);
        }
        Err(first)
    }

    /// Which pieces of a transfer come next, up to `most`, and how many there are.
    pub fn waiting(&self, id: &TransferId, most: usize) -> (Vec<At>, usize) {
        let q = self.0.lock().unwrap();
        let its = q.of.iter().find(|(of, _)| *of == (*id, Kind::Pieces));
        its.map_or_else(Default::default, |(_, all)| {
            let pieces = all.iter().filter_map(|what| match what {
                What::Piece(at) => Some(*at),
                _ => None,
            });
            (pieces.take(most).collect(), all.len())
        })
    }

    /// Of these, those that still wait, to send them now.
    pub fn take(&self, id: &TransferId, mut these: Vec<At>) -> Vec<At> {
        let mut q = self.0.lock().unwrap();
        let q = &mut *q;
        let of = |at: &At| ServeReq {
            id: *id,
            what: What::Piece(*at),
        };
        these.retain(|at| q.all.remove(&of(at)));
        if let Some(nth) = q.of.iter().position(|(of, _)| *of == (*id, Kind::Pieces)) {
            let its = &mut q.of[nth].1;
            // They're the next ones, but for a few.
            let taken: HashSet<_> = these.iter().map(|at| What::Piece(*at)).collect();
            let mut left = taken.len();
            its.retain(|what| {
                let is = left > 0 && taken.contains(what);
                left -= usize::from(is);
                !is
            });
            if its.is_empty() {
                q.of.remove(nth);
            }
        }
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

    fn some(of: u8, at: std::ops::Range<u64>) -> impl Iterator<Item = (TransferId, What)> {
        let id = TransferId([of; 16]);
        at.map(move |at| (id, What::Piece((at, 1))))
    }

    fn all(asked: &Asked, slow: Option<u8>) -> Vec<(u8, u64)> {
        let wait = |(id, _): &Of| Duration::from_secs((slow == Some(id.0[0])).into());
        let next = || match asked.next(wait).ok()? {
            ServeReq {
                id,
                what: What::Piece((at, _)),
            } => Some((id.0[0], at)),
            _ => None,
        };
        std::iter::from_fn(next).collect()
    }

    #[test]
    fn each_once_and_in_turn() {
        let asked = Asked::default();
        asked.add(some(1, 0..3)).unwrap();
        asked.add(some(2, 0..2)).unwrap();
        asked.add(some(1, 1..4)).unwrap();
        let sent = all(&asked, None);
        assert_eq!(sent, [(1, 0), (2, 0), (1, 1), (2, 1), (1, 2), (1, 3)]);
        assert_eq!(asked.next(|_| Duration::ZERO), Err(None));
        // Once sent it can be asked for again. Of each there's a limit.
        let most = MOST as u64;
        asked.add(some(1, 0..most)).unwrap();
        asked.add(some(2, 0..most)).unwrap();
        asked.add(some(2, 0..most)).unwrap();
        asked.add(some(2, 8..most + 1)).unwrap_err();
    }

    #[test]
    fn who_waits_holds_up_nobody() {
        let asked = Asked::default();
        asked.add(some(1, 0..2)).unwrap();
        asked.add(some(2, 0..2)).unwrap();
        assert_eq!(all(&asked, Some(1)), [(2, 0), (2, 1)]);
        let second = Duration::from_secs(1);
        assert_eq!(asked.next(|_| second), Err(Some(second)));
        assert_eq!(all(&asked, None), [(1, 0), (1, 1)]);
        // Nor does finding out what files are made of.
        let of = Region {
            files: 0..1,
            bytes: 0..1,
        };
        let id = TransferId([1; 16]);
        asked.add([(id, What::Cuts(of))]).unwrap();
        asked.add(some(1, 0..1)).unwrap();
        asked.add([(id, What::Page(1))]).unwrap();
        let busy = |(_, kind): &Of| match kind {
            Kind::Cuts => second,
            _ => Duration::ZERO,
        };
        let next = || asked.next(busy).map(|req| req.of().1);
        assert_eq!([next(), next()], [Ok(Kind::Pieces), Ok(Kind::Pages)]);
        assert_eq!(next(), Err(Some(second)));
    }

    #[test]
    fn several_at_once() {
        let asked = Asked::default();
        asked.add(some(1, 0..5)).unwrap();
        asked.add(some(2, 0..1)).unwrap();
        let id = TransferId([1; 16]);
        let (first, waiting) = asked.waiting(&id, 3);
        assert_eq!((first.len(), waiting), (3, 5));
        asked.withdraw(|req| req.id == id && req.what == What::Piece((1, 1)));
        assert_eq!(asked.take(&id, first), [(0, 1), (2, 1)]);
        assert_eq!(all(&asked, None), [(1, 3), (2, 0), (1, 4)]);
        assert_eq!(asked.waiting(&id, 3), (vec![], 0));
    }
}
