//! What a device asked for over one connection, until it's sent.

use super::ranges::Ranges;
use crate::{
    manifest::TransferId,
    wire::{At, Region},
    Error, Result,
};
#[cfg(kani)]
use proofs::{HashSet, VecDeque};
#[cfg(not(kani))]
use std::collections::{HashSet, VecDeque};
use std::{sync::Mutex, time::Duration};
use tokio::sync::Notify;

/// Of one transfer nobody asks for so much at once.
const MOST: usize = if cfg!(kani) { 3 } else { 1 << 14 };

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
    fn place(&self, of: &Of) -> Option<usize> {
        // It's mostly the same as the last time.
        self.of.iter().rposition(|(its, _)| its == of)
    }

    /// Unless it waits already.
    fn add(&mut self, req: ServeReq) -> Result<()> {
        if self.all.contains(&req) {
            return Ok(());
        }
        let of = req.of();
        if self.place(&of).is_none() {
            self.of.push_back((of, VecDeque::new()));
        }
        let at = self.place(&of).unwrap();
        let its = &mut self.of[at].1;
        if its.len() >= MOST {
            return Err(Error::protocol("too much asked for at once"));
        }
        its.push_back(req.what.clone());
        self.all.insert(req);
        Ok(())
    }

    /// The first of this line, which goes to the end then. None if it was withdrawn just now.
    fn next(&mut self, of: &Of) -> Option<ServeReq> {
        let (of, mut its) = self.of.remove(self.place(of)?)?;
        let what = its.pop_front()?;
        let req = ServeReq { id: of.0, what };
        self.all.remove(&req);
        if !its.is_empty() {
            self.of.push_back((of, its));
        }
        Some(req)
    }

    /// Whether it still waited. It's one of the next, but for a few.
    fn take(&mut self, req: ServeReq) -> bool {
        let waited = self.all.remove(&req);
        if let (true, Some(nth)) = (waited, self.place(&req.of())) {
            let its = &mut self.of[nth].1;
            if let Some(at) = its.iter().position(|what| *what == req.what) {
                its.remove(at);
            }
            if its.is_empty() {
                self.of.remove(nth);
            }
        }
        waited
    }

    /// Without these, each of which is `gone`.
    fn remove(&mut self, these: impl Fn(&ServeReq) -> bool, mut gone: impl FnMut(ServeReq)) {
        let all = &mut self.all;
        self.of.retain_mut(|((id, _), its)| {
            its.retain(|what| {
                let what = what.clone();
                let req = ServeReq { id: *id, what };
                let goes = these(&req);
                if goes {
                    all.remove(&req);
                    gone(req);
                }
                !goes
            });
            !its.is_empty()
        });
    }
}

impl Asked {
    /// Add these, but for those that are waiting already. Whoever asks for more than anyone would
    /// is up to no good.
    pub fn add(&self, these: impl IntoIterator<Item = (TransferId, What)>) -> Result<()> {
        let mut q = self.0.lock().unwrap();
        for (id, what) in these {
            q.add(ServeReq { id, what })?;
        }
        self.1.notify_one();
        Ok(())
    }

    /// They would rather have these over another connection. Which of them were waiting here.
    pub fn withdraw(&self, these: impl Fn(&ServeReq) -> bool) -> Vec<ServeReq> {
        let mut gone = Vec::new();
        let mut q = self.0.lock().unwrap();
        q.remove(these, |req| gone.push(req));
        gone
    }

    /// They have these pieces by now.
    pub fn not_these(&self, id: &TransferId, has: &Ranges) {
        let these = |req: &ServeReq| match req.what {
            What::Piece((at, len)) => {
                req.id == *id && has.has_all(at..at.saturating_add(len.into()))
            }
            _ => false,
        };
        self.0.lock().unwrap().remove(these, drop);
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
            } else if let Some(req) = self.0.lock().unwrap().next(&of) {
                return Ok(req);
            }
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
        let of = |at: &At| ServeReq {
            id: *id,
            what: What::Piece(*at),
        };
        these.retain(|at| q.take(of(at)));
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

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::whole::small_number;
    use std::{
        cell::Cell, cmp::PartialEq as Same, marker::PhantomData, mem::ManuallyDrop, ops::Range,
    };

    const LINES: usize = 3;
    /// Two may be added.
    const ROOM: usize = LINES + 2;

    /// In place of the standard library's: a few, one after the other, maybe with gaps. Nothing is
    /// ever moved in it, and each is in memory of its own, which is much less to prove. So a place in
    /// it is where one is, and not how many are before it.
    pub struct VecDeque<T: 'static>([Option<&'static mut T>; ROOM]);

    impl<T> VecDeque<T> {
        pub fn new() -> Self {
            Self([const { None }; ROOM])
        }

        pub fn len(&self) -> usize {
            let mut len = 0;
            for one in &self.0 {
                len += usize::from(one.is_some());
            }
            len
        }

        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }

        pub fn iter(&self) -> Iter<'_, T> {
            Iter(self, 0)
        }

        fn put(&mut self, at: usize, new: T) {
            self.0[at] = Some(Box::leak(Box::new(new)));
        }

        pub fn push_back(&mut self, new: T) {
            let at = if self.0[ROOM - 2].is_none() {
                ROOM - 2
            } else {
                ROOM - 1
            };
            assert!(self.0[ROOM - 1].is_none(), "more than there is room for");
            self.put(at, new);
        }

        pub fn remove(&mut self, at: usize) -> Option<T> {
            for n in 0..ROOM {
                if n == at {
                    let one = self.0[n].take()?;
                    return Some(unsafe { std::ptr::read(one) });
                }
            }
            None
        }

        pub fn pop_front(&mut self) -> Option<T> {
            for n in 0..ROOM {
                if self.0[n].is_some() {
                    return self.remove(n);
                }
            }
            None
        }

        pub fn retain(&mut self, mut stays: impl FnMut(&T) -> bool) {
            self.retain_mut(|one| stays(one));
        }

        pub fn retain_mut(&mut self, mut stays: impl FnMut(&mut T) -> bool) {
            for one in &mut self.0 {
                if one.as_mut().is_some_and(|one| !stays(one)) {
                    *one = None;
                }
            }
        }
    }

    impl<T> Default for VecDeque<T> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<T> std::ops::Index<usize> for VecDeque<T> {
        type Output = T;
        fn index(&self, _: usize) -> &T {
            unreachable!()
        }
    }

    impl<T> std::ops::IndexMut<usize> for VecDeque<T> {
        fn index_mut(&mut self, at: usize) -> &mut T {
            for (n, one) in self.0.iter_mut().enumerate() {
                if n == at {
                    return one.as_mut().unwrap();
                }
            }
            unreachable!()
        }
    }

    pub struct Iter<'a, T: 'static>(&'a VecDeque<T>, usize);

    impl<'a, T> Iterator for Iter<'a, T> {
        type Item = &'a T;
        fn next(&mut self) -> Option<&'a T> {
            while self.1 < ROOM {
                self.1 += 1;
                if let Some(one) = &self.0 .0[self.1 - 1] {
                    return Some(one);
                }
            }
            None
        }
    }

    impl<T> Iter<'_, T> {
        /// Nobody here looks for what's there twice.
        pub fn position(&mut self, mut is: impl FnMut(&T) -> bool) -> Option<usize> {
            let mut at = None;
            for (n, one) in self.0 .0.iter().enumerate() {
                if one.as_ref().is_some_and(|one| is(one)) {
                    at = Some(n);
                }
            }
            at
        }

        pub fn rposition(&mut self, is: impl FnMut(&T) -> bool) -> Option<usize> {
            self.position(is)
        }
    }

    static mut ONE: Option<&ServeReq> = None;

    /// Any request there is, the same one all along: what holds for it holds for each.
    fn one() -> &'static ServeReq {
        unsafe { ONE.unwrap() }
    }

    /// In place of the standard library's: only whether `one` is in it is known. Of others it says
    /// anything, which is more than it really does.
    pub struct HashSet<T>(bool, PhantomData<T>);

    impl<T> Default for HashSet<T> {
        fn default() -> Self {
            Self(false, PhantomData)
        }
    }

    impl HashSet<ServeReq> {
        pub fn contains(&self, it: &ServeReq) -> bool {
            if it == one() {
                self.0
            } else {
                kani::any()
            }
        }

        pub fn insert(&mut self, it: ServeReq) {
            self.0 |= it == *one();
        }

        pub fn remove(&mut self, it: &ServeReq) -> bool {
            let was = self.contains(it);
            self.0 &= it != one();
            was
        }
    }

    /// Nothing is done with the numbers but to compare them, and there are few of them.
    fn any_id() -> TransferId {
        let mut id = [0; 16];
        id[0] = kani::any();
        TransferId(id)
    }

    fn any_kind() -> Kind {
        match kani::any() {
            0 => Kind::Pages,
            1 => Kind::Cuts,
            _ => Kind::Pieces,
        }
    }

    fn any_what(kind: Kind) -> What {
        let it = small_number();
        match kind {
            Kind::Pages => What::Page(it),
            Kind::Cuts => What::Cuts(Region {
                files: it..0,
                bytes: 0..0,
            }),
            Kind::Pieces => What::Piece((it, 1)),
        }
    }

    fn any_req() -> ServeReq {
        ServeReq {
            id: any_id(),
            what: any_what(any_kind()),
        }
    }

    /// Any there is.
    fn any() -> Queue {
        unsafe { ONE = Some(Box::leak(Box::new(any_req()))) };
        let mut q = Queue::default();
        let lines = kani::any_where(|lines| *lines <= LINES);
        for line in 0..LINES {
            let of: Of = (any_id(), any_kind());
            let long = kani::any_where(|long| (1..=MOST).contains(long));
            let mut its = VecDeque::new();
            for n in 0..MOST {
                let what = any_what(of.1);
                if n < long {
                    its.put(n, what);
                }
            }
            if line < lines {
                kani::assume(q.place(&of).is_none());
                q.of.put(line, (of, its));
            }
        }
        let times = places(&q, one()).0;
        kani::assume(times <= 1);
        q.all.0 = times == 1;
        q
    }

    /// How often it's in it, and where in its line.
    fn places(q: &Queue, req: &ServeReq) -> (u8, usize) {
        let (mut times, mut at) = (0, 0);
        for line in &q.of.0 {
            let Some((of, its)) = line else {
                continue;
            };
            for n in 0..ROOM {
                let is = its.0[n].as_ref().is_some_and(|what| **what == req.what);
                if is && of.0 == req.id {
                    assert!(*of == req.of(), "in a line for something else");
                    (times, at) = (times + 1, n);
                }
            }
        }
        (times, at)
    }

    /// Each that waits is in one place, and no line is empty, too long or there twice.
    fn check(q: &Queue) {
        assert!(places(q, one()).0 == u8::from(q.all.0));
        for n in 0..ROOM {
            if let Some((of, its)) = q.of.0[n].as_deref() {
                assert!(!its.is_empty() && its.len() <= MOST);
                assert!(q.place(of) == Some(n), "two lines for the same");
            }
        }
    }

    /// The same, but at once.
    fn is_same(a: &TransferId, b: &TransferId) -> bool {
        u128::from_ne_bytes(a.0) == u128::from_ne_bytes(b.0)
    }

    #[kani::proof]
    #[kani::stub(<TransferId as Same>::eq, is_same)]
    #[kani::unwind(11)]
    fn what_is_asked_for_waits() {
        let (mut q, new) = (any(), any_req());
        let req = one();
        let of: Of = (any_id(), any_kind());
        let (was, line) = (places(&q, req), q.place(&of));
        let added = q.add(new.clone());
        let added = ManuallyDrop::new(added).is_ok();
        check(&q);
        let is = places(&q, req);
        if was.0 == 1 {
            assert!(is == was, "it's still where it was");
        } else {
            assert!(is.0 == u8::from(added && new == *req));
        }
        match line {
            Some(line) => assert!(q.place(&of) == Some(line), "nobody gets ahead of it"),
            None => assert!(q.place(&of).is_none_or(|nth| nth >= LINES)),
        }
        kani::cover!(!added, "too much");
        kani::cover!(is.0 > was.0 && line.is_some(), "one more");
        kani::cover!(q.of.len() > LINES, "a line more");
        kani::cover!(added && new == *req && was.0 == 1, "twice");
    }

    #[kani::proof]
    #[kani::stub(<TransferId as Same>::eq, is_same)]
    #[kani::unwind(11)]
    fn the_first_of_a_line_is_sent_and_the_line_goes_last() {
        let (mut q, req) = (any(), one());
        let (its, other): (Of, Of) = ((any_id(), any_kind()), (any_id(), any_kind()));
        let (was, line) = (places(&q, req), q.place(&its));
        let before = q.place(&other);
        let next = q.next(&its);
        check(&q);
        let is = places(&q, req);
        assert!(next.is_some() == line.is_some());
        if next.as_ref() == Some(req) {
            assert!(was == (1, 0) && is.0 == 0 && req.of() == its);
        } else {
            assert!(is == was, "it's lost");
        }
        let after = q.place(&other);
        if other == its {
            assert!(after.is_none_or(|at| at >= LINES));
        } else {
            assert!(after == before);
        }
        kani::cover!(next.is_none(), "it was withdrawn just now");
        kani::cover!(
            next.is_some() && q.place(&its).is_some(),
            "there's more of it"
        );
        kani::cover!(next.is_some() && q.place(&its).is_none(), "that was all");
    }

    /// In place of `Queue::next`: as proven above, it's some request of that line if it's there.
    fn some_of(q: &mut Queue, of: &Of) -> Option<ServeReq> {
        q.place(of)?;
        let what = any_what(of.1);
        Some(ServeReq { id: of.0, what })
    }

    /// Those before it have their turn first, and nobody else: whoever had it is behind it then. New
    /// lines may come while it's found out who has to wait, and as proven above they're behind it too.
    #[kani::proof]
    #[kani::stub(<TransferId as Same>::eq, is_same)]
    #[kani::stub(Queue::next, some_of)]
    #[kani::unwind(11)]
    fn each_line_has_its_turn() {
        let of = || (any_id(), any_kind());
        let (mut q, its): (_, [Of; LINES]) = (Queue::default(), [of(), of(), of()]);
        for n in 0..LINES {
            kani::assume(q.place(&its[n]).is_none());
            q.of.put(n, (its[n], VecDeque::new()));
        }
        let waits: [bool; LINES] = kani::any();
        let asked = Asked(Mutex::new(q), Notify::new());
        let next = asked.next(|which| {
            let (mut q, new) = (asked.0.lock().unwrap(), of());
            if q.place(&new).is_none() && q.of.0[ROOM - 1].is_none() && kani::any() {
                q.of.push_back((new, VecDeque::new()));
            }
            let mut wait = 0;
            for n in 0..LINES {
                wait += u64::from(waits[n] && its[n] == *which);
            }
            Duration::from_secs(wait)
        });
        let first = waits.iter().position(|waits| !waits);
        match (&next, first) {
            (Ok(next), Some(first)) => assert!(next.of() == its[first]),
            (Err(wait), None) => assert!(*wait == Some(Duration::from_secs(1))),
            _ => panic!("nothing is sent, or it should wait"),
        }
        kani::cover!(first == Some(2), "the last one");
        kani::cover!(first.is_none(), "all wait");
    }

    #[kani::proof]
    #[kani::stub(<TransferId as Same>::eq, is_same)]
    #[kani::unwind(11)]
    fn what_goes_along_is_taken_once() {
        let (mut q, one, req) = (any(), any_req(), one());
        let of: Of = (any_id(), any_kind());
        let (was, line) = (places(&q, req), q.place(&of));
        let is_it = one == *req;
        let taken = q.take(one);
        check(&q);
        let is = places(&q, req);
        assert!(!is_it || taken == (was.0 == 1) && is.0 == 0);
        assert!(is_it || is == was, "it's still where it was");
        assert!(q.place(&of).is_none_or(|nth| Some(nth) == line));
        kani::cover!(taken && is.0 == 1, "others stay");
        kani::cover!(
            q.place(&of).is_none() && line.is_some(),
            "that was all of a line"
        );
        kani::cover!(!taken && is_it, "it had been sent");
    }

    #[kani::proof]
    #[kani::stub(<TransferId as Same>::eq, is_same)]
    #[kani::unwind(11)]
    fn what_is_withdrawn_is_gone_and_the_rest_stays() {
        let (mut q, req) = (any(), one());
        let of: Of = (any_id(), any_kind());
        let (was, line, goes) = (places(&q, req), q.place(&of), Cell::new(false));
        let (times, others) = (Cell::new(0), Cell::new(0));
        let these = |one: &ServeReq| {
            let one_goes = kani::any();
            if one == req {
                goes.set(one_goes);
            }
            one_goes
        };
        q.remove(these, |one| {
            let which = if one == *req { &times } else { &others };
            which.set(which.get() + 1);
        });
        check(&q);
        let is = places(&q, req);
        let times = times.get();
        assert!(is.0 + times == was.0 && times == u8::from(goes.get()));
        assert!(is.1 <= was.1 && q.place(&of).is_none_or(|nth| Some(nth) <= line));
        kani::cover!(times == 1, "it's gone");
        kani::cover!(is.0 == 1 && others.get() > 0, "others are");
        kani::cover!(q.place(&of).is_none() && line.is_some(), "a line is");
    }

    static mut HAS: bool = false;

    /// In place of `Ranges::has_all`: it says anything, and what it said of `one` is noted.
    fn has_all(_: &Ranges, r: Range<u64>) -> bool {
        let has = kani::any();
        if matches!(one().what, What::Piece((at, len)) if r == (at..at.saturating_add(len.into())))
        {
            unsafe { HAS = has };
        }
        has
    }

    /// Whatever they have by now isn't sent, and everything else is.
    #[kani::proof]
    #[kani::stub(<TransferId as Same>::eq, is_same)]
    #[kani::stub(Ranges::has_all, has_all)]
    #[kani::unwind(11)]
    fn what_they_have_is_not_sent() {
        let (q, id, req) = (any(), any_id(), one());
        let was = places(&q, req);
        let asked = Asked(Mutex::new(q), Notify::new());
        asked.not_these(&id, &Ranges::default());
        let q = asked.0.into_inner().unwrap();
        check(&q);
        let is = places(&q, req);
        let has = unsafe { HAS } && req.of() == (id, Kind::Pieces);
        assert!(is == if has { (0, 0) } else { was });
        kani::cover!(has && was.0 == 1, "they have it");
        kani::cover!(is.0 == 1 && req.id == id, "they don't");
    }
}
