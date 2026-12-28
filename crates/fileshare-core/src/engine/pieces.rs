//! The pieces of a transfer that are known and not here: where each is, and which to ask for next.
//! Of those with the same content one comes, and the others with it.

#[cfg(kani)]
use super::small::{BTreeMap, BTreeSet};
use crate::{manifest::Hash, wire::At};
#[cfg(not(kani))]
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Which piece is next: how soon its file is wanted, and where it is.
pub type Key = (u8, u64);

/// Bytes of the tape that are asked for or checked as one. What says that two have the same content
/// is the same for both, and nothing more is asked of that here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece<H = Hash> {
    pub at: u64,
    pub file: u64,
    /// Where the file begins.
    pub start: u64,
    pub len: u32,
    pub hash: H,
}

/// Where a piece is that's known and not here yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Where {
    /// It can be asked for.
    Todo,
    /// Someone here may have it.
    Seeking,
    Asked,
    Writing,
    /// The same as another one that's known, and comes with it.
    Twin,
}

#[derive(Clone, Debug)]
struct Known<H> {
    piece: Piece<H>,
    place: Where,
    rank: u8,
}

pub struct Pieces<H = Hash> {
    all: BTreeMap<u64, Known<H>>,
    todo: BTreeSet<Key>,
    /// How many bytes those are.
    waiting: u64,
    twins: BTreeSet<(H, u64)>,
    /// How many there are of each content that aren't twins: never none.
    come: BTreeMap<H, u32>,
    /// The first that came to those to ask for since this was last looked at, and whether some of
    /// them hadn't been there before.
    pub again: Option<(Key, bool)>,
}

impl<H> Default for Pieces<H> {
    fn default() -> Self {
        Self {
            all: Default::default(),
            todo: Default::default(),
            waiting: 0,
            twins: Default::default(),
            come: Default::default(),
            again: None,
        }
    }
}

impl<H: Ord + Copy> Pieces<H> {
    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    /// How many bytes can be asked for.
    pub fn waiting(&self) -> u64 {
        self.waiting
    }

    pub fn place(&self, at: u64) -> Option<Where> {
        self.all.get(&at).map(|k| k.place)
    }

    pub fn key(&self, at: u64) -> Option<Key> {
        self.all.get(&at).map(|k| (k.rank, at))
    }

    /// Those to ask for from this one on.
    pub fn todo(&self, from: Key) -> impl Iterator<Item = (Key, At)> + '_ {
        let len = |at| self.all.get(at).map_or(0, |k| k.piece.len);
        (self.todo.range(from..)).map(move |key| (*key, (key.1, len(&key.1))))
    }

    /// It's [`Where::Seeking`] from now on. Unless `twins` are waited for, and it's one.
    pub fn add(&mut self, piece: Piece<H>, rank: u8, twins: bool) -> bool {
        self.forget(piece.at);
        let is_new = !twins || !self.come.contains_key(&piece.hash);
        let place = if is_new { Where::Seeking } else { Where::Twin };
        self.all.insert(piece.at, Known { piece, place, rank });
        self.is_twin(&piece, !is_new, None);
        is_new
    }

    /// Note whether it's one from now on, and whether it was, if it was there.
    fn is_twin(&mut self, piece: &Piece<H>, is: bool, was: Option<bool>) {
        let key = (piece.hash, piece.at);
        if was == Some(is) {
            return;
        }
        let less = was == Some(false);
        let come = self.come.remove(&piece.hash).unwrap_or(0);
        let come = come + u32::from(!is) - u32::from(less);
        if come > 0 {
            self.come.insert(piece.hash, come);
        }
        if is {
            self.twins.insert(key);
        } else {
            self.twins.remove(&key);
        }
    }

    /// Move it on, which makes it one that comes. None if it isn't known any more.
    pub fn put(&mut self, at: u64, to: Where) -> Option<Piece<H>> {
        let known = self.all.get_mut(&at)?;
        let (piece, key) = (known.piece, (known.rank, at));
        let was = std::mem::replace(&mut known.place, to);
        self.is_twin(&piece, to == Where::Twin, Some(was == Where::Twin));
        self.leaves(was, key, piece.len);
        if to == Where::Todo {
            self.todo.insert(key);
            self.waiting += u64::from(piece.len);
            let new = was == Where::Seeking;
            let (first, some) = self.again.unwrap_or((key, new));
            self.again = Some((first.min(key), some || new));
        }
        Some(piece)
    }

    fn leaves(&mut self, was: Where, key: Key, len: u32) {
        if was == Where::Todo {
            self.todo.remove(&key);
            self.waiting -= u64::from(len);
        }
    }

    /// It isn't wanted any more, or is here. If it was the last of its content that comes, one that's
    /// the same has to.
    pub fn forget(&mut self, at: u64) {
        let Some(Known { piece, place, rank }) = self.all.remove(&at) else {
            return;
        };
        self.leaves(place, (rank, at), piece.len);
        if place == Where::Twin {
            self.twins.remove(&(piece.hash, at));
            return;
        }
        let come = self.come.remove(&piece.hash).unwrap_or(1) - 1;
        if come > 0 {
            self.come.insert(piece.hash, come);
        } else if let Some(next) = self.twin(&piece.hash) {
            self.put(next, Where::Todo);
        }
    }

    fn twin(&self, of: &H) -> Option<u64> {
        let mut all = self.twins.range((*of, 0)..=(*of, u64::MAX));
        all.next().map(|(_, at)| *at)
    }

    pub fn forget_all(&mut self, bytes: Range<u64>) {
        while let Some(at) = self.all.range(bytes.clone()).next().map(|(at, _)| *at) {
            self.forget(at);
        }
    }

    /// This one is here, and about to be written: which it is, if it's wanted, and those that are the
    /// same.
    pub fn comes(&mut self, at: u64, len: u32) -> Vec<Piece<H>> {
        let fits = |k: &&Known<H>| k.piece.len == len && k.place != Where::Writing;
        let Some(hash) = self.all.get(&at).filter(fits).map(|k| k.piece.hash) else {
            return Vec::new();
        };
        let (mut all, mut next) = (Vec::new(), Some(at));
        while let Some(piece) = next.and_then(|at| self.put(at, Where::Writing)) {
            all.push(piece);
            next = self.twin(&hash);
        }
        all
    }

    /// Whether it's still to be written.
    pub fn is_written(&self, piece: &Piece<H>) -> bool {
        let known = self.all.get(&piece.at);
        known.is_some_and(|k| k.place == Where::Writing && k.piece == *piece)
    }

    /// The user wants others first.
    pub fn sort(&mut self, rank: impl Fn(u64) -> u8) {
        for (at, k) in &mut self.all {
            let now = rank(k.piece.file);
            if now != k.rank && k.place == Where::Todo {
                self.todo.remove(&(k.rank, *at));
                self.todo.insert((now, *at));
            }
            k.rank = now;
        }
        self.again = Some(Default::default());
    }
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;

    const WHERE: [Where; 5] = [
        Where::Todo,
        Where::Seeking,
        Where::Asked,
        Where::Writing,
        Where::Twin,
    ];

    fn place() -> Where {
        WHERE[kani::any_where::<usize, _>(|n| *n < WHERE.len())]
    }

    fn piece(at: u64) -> Piece<u8> {
        Piece {
            at,
            file: 0,
            start: 0,
            len: kani::any(),
            hash: kani::any(),
        }
    }

    /// Any two, one or none that are known, wherever they are.
    fn some() -> Pieces<u8> {
        let one = |at| {
            let (piece, place, rank) = (piece(at), place(), kani::any());
            kani::any::<bool>().then_some(Known { piece, place, rank })
        };
        let (a, b): (u64, u64) = (kani::any(), kani::any());
        kani::assume(a < b);
        let (a, b) = (one(a), one(b));
        let is = |k: &Option<Known<u8>>, at: Where| k.as_ref().is_some_and(|k| k.place == at);
        let todo = |k: &Option<Known<u8>>| {
            let k = k.as_ref().filter(|k| k.place == Where::Todo)?;
            Some((k.rank, k.piece.at))
        };
        let twin = |k: &Option<Known<u8>>| {
            let k = k.as_ref().filter(|k| k.place == Where::Twin)?;
            Some((k.piece.hash, k.piece.at))
        };
        let len = |k: &Option<Known<u8>>| match is(k, Where::Todo) {
            true => k.as_ref().map_or(0, |k| k.piece.len.into()),
            false => 0,
        };
        let comes = |k: &Option<Known<u8>>| {
            let k = k.as_ref().filter(|k| k.place != Where::Twin)?;
            Some((k.piece.hash, 1))
        };
        let both = match (comes(&a), comes(&b)) {
            (Some((x, _)), Some((y, _))) if x == y => [Some((x, 2)), None, None],
            (x, y) => [x, y, None],
        };
        let entry = |k: Option<Known<u8>>| k.map(|k| (k.piece.at, k));
        let it = Pieces {
            todo: BTreeSet::of([todo(&a), todo(&b), None]),
            waiting: len(&a) + len(&b),
            twins: BTreeSet::of([twin(&a), twin(&b), None]),
            come: BTreeMap::of(both),
            all: BTreeMap::of([entry(a), entry(b), None]),
            again: None,
        };
        for one in it.all.each() {
            if let Some((_, k)) = one {
                kani::assume(come(&it, k.piece.hash) > 0);
            }
        }
        it
    }

    /// How many of this content come by themselves.
    fn come(it: &Pieces<u8>, hash: u8) -> u32 {
        let mut n = 0;
        for one in it.all.each() {
            if let Some((_, k)) = one {
                n += u32::from(k.piece.hash == hash && k.place != Where::Twin);
            }
        }
        n
    }

    /// What's said of them elsewhere is what they are: that's so for whichever is looked at.
    fn is_right(it: &Pieces<u8>) {
        let (at, rank, hash) = (kani::any(), kani::any(), kani::any());
        let k = it.all.get(&at);
        let is = |place| k.filter(|k| k.place == place);
        let todo = is(Where::Todo).is_some_and(|k| k.rank == rank);
        assert_eq!(it.todo.contains(&(rank, at)), todo);
        let twin = is(Where::Twin).is_some_and(|k| k.piece.hash == hash);
        assert_eq!(it.twins.contains(&(hash, at)), twin);
        let n = come(it, hash);
        assert_eq!(it.come.get(&hash).copied(), (n > 0).then_some(n));
        assert!(!twin || n > 0);
        let mut waiting = 0;
        for one in it.all.each() {
            if let Some((_, k)) = one {
                let is = k.place == Where::Todo;
                waiting += if is { u64::from(k.piece.len) } else { 0 };
            }
        }
        assert_eq!(it.waiting, waiting);
        assert!(k.is_none_or(|k| k.piece.at == at));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn a_new_one_is_sought_or_comes_with_another() {
        let mut it = some();
        let (piece, twins) = (piece(kani::any()), kani::any());
        kani::assume(it.place(piece.at).is_none());
        let is_new = it.add(piece, kani::any(), twins);
        let place = it.place(piece.at);
        assert!(place == Some(if is_new { Where::Seeking } else { Where::Twin }));
        assert!(twins || is_new);
        is_right(&it);
    }

    /// Whoever moves one on: it's there then, and no other one moves.
    #[kani::proof]
    #[kani::unwind(4)]
    fn one_that_moves_on_is_where_it_was_put() {
        let mut it = some();
        let (at, to, other): (_, _, u64) = (kani::any(), place(), kani::any());
        kani::assume(to != Where::Twin && other != at);
        let was = (it.place(at), it.place(other));
        let is = it.put(at, to);
        assert_eq!(is.is_some(), was.0.is_some());
        assert_eq!(it.place(at), was.0.map(|_| to));
        assert!(it.place(other) == was.1);
        is_right(&it);
    }

    /// If one is given up others waited for, one of those comes.
    #[kani::proof]
    #[kani::unwind(4)]
    fn one_that_is_forgotten_leaves_nobody_waiting() {
        let mut it = some();
        let (at, other): (_, u64) = (kani::any(), kani::any());
        kani::assume(other != at);
        let was = it.place(other);
        it.forget(at);
        assert!(it.place(at).is_none());
        let now = it.place(other);
        assert!(now == was || was == Some(Where::Twin) && now == Some(Where::Todo));
        is_right(&it);
    }

    /// With one that comes, all that are the same are written.
    #[kani::proof]
    #[kani::unwind(4)]
    fn one_that_comes_brings_the_others() {
        let mut it = some();
        let (at, len, other): (_, _, u64) = (kani::any(), kani::any(), kani::any());
        let was = it.all.get(&at).cloned();
        let twin = it.all.get(&other).cloned();
        let all = it.comes(at, len);
        let fits = was.as_ref();
        let fits = fits.is_some_and(|k| k.piece.len == len && k.place != Where::Writing);
        assert_eq!(all.first().map(|p| p.at), fits.then_some(at));
        let same = twin.is_some_and(|k| {
            k.place == Where::Twin && was.is_some_and(|w| w.piece.hash == k.piece.hash)
        });
        if fits && (other == at || same) {
            assert!(it.place(other) == Some(Where::Writing));
        }
        is_right(&it);
    }
}
