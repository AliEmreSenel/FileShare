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
    /// When it's written: see [`Pieces::turn`].
    pub turn: u64,
}

/// Where a piece is that's known and not here yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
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
    /// Goes up whenever a piece that's being written isn't wanted any more. What comes after that is
    /// only written once that's over, as it may be for the same place.
    pub turn: u64,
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
            turn: 0,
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

    pub fn hash(&self, at: u64) -> Option<H> {
        self.all.get(&at).map(|k| k.piece.hash)
    }

    /// The last one that any of these bytes is in.
    pub fn last_in(&self, bytes: Range<u64>) -> Option<Range<u64>> {
        let (at, last) = self.all.range(..bytes.end).next_back()?;
        let end = at + u64::from(last.piece.len);
        (end > bytes.start).then_some(*at..end)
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
        if to == Where::Writing {
            known.piece.turn = self.turn;
        }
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

    /// It isn't wanted any more.
    pub fn forget(&mut self, at: u64) {
        self.turn += u64::from(self.place(at) == Some(Where::Writing));
        self.done(at);
    }

    /// It's here. If it was the last of its content that comes, one that's the same has to.
    pub fn done(&mut self, at: u64) {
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
    use crate::engine::whole::{any_others, any_small_one, small_number};

    fn piece(at: u64) -> Piece<u8> {
        Piece {
            at,
            file: 0,
            start: 0,
            len: kani::any(),
            hash: kani::any(),
            turn: kani::any(),
        }
    }

    /// Any two, one or none that are known, wherever they are.
    fn some() -> Pieces<u8> {
        let (a, b) = (kani::any(), kani::any());
        kani::assume(a < b);
        both(piece(a), piece(b))
    }

    fn both(a: Piece<u8>, b: Piece<u8>) -> Pieces<u8> {
        let one = |piece| {
            let (place, rank) = (kani::any(), kani::any());
            kani::any::<bool>().then_some(Known { piece, place, rank })
        };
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
            turn: kani::any_where(|n| *n < 1 << 60),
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
        let (at, to, other): (u64, Where, u64) = (kani::any(), kani::any(), kani::any());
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
        let hash = |at| it.all.get(&at).map(|k| k.piece.hash);
        let waits = was == Some(Where::Twin) && hash(at) == hash(other);
        it.forget(at);
        assert!(it.place(at).is_none());
        let now = it.place(other);
        assert!(now == if waits { Some(Where::Todo) } else { was });
        kani::cover!(waits, "it waited for that one");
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

    /// Any two that there can be, one or none: one of them has the byte, or none has. Nothing is
    /// done with the numbers but to compare them, and there are few of them: so small ones do.
    fn as_known(does: impl FnOnce(&mut Pieces<u8>, known::Its<u8>)) {
        any_small_one();
        any_others();
        let (a, b) = (any_piece(), any_piece());
        kani::assume(a.at + u64::from(a.len) <= b.at && a.at < b.at);
        let mut it = both(a, b);
        let was = known::of(&it);
        does(&mut it, was);
        kani::cover!(true, "it can get this far");
    }

    fn any_piece() -> Piece<u8> {
        let it = Piece {
            at: small_number(),
            file: small_number(),
            start: small_number(),
            len: kani::any::<u8>().into(),
            hash: kani::any(),
            turn: kani::any(),
        };
        kani::assume(known::is_right(&it));
        it
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_asked_of_them_is_known() {
        as_known(|it, was| {
            let (at, bytes) = (small_number(), small_number()..small_number());
            assert!(known::may_be_at(&was, at, it.place(at)));
            assert!(known::may_be_last(&was, &bytes, &it.last_in(bytes.clone())));
            assert!(known::may_count(&was, it.len(), it.waiting()));
            assert!(it.is_empty() == (it.len() == 0));
            let piece = any_piece();
            assert!(known::may_be_written(&was, &piece, it.is_written(&piece)));
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn where_a_new_one_is_is_known() {
        as_known(|it, was| {
            let (piece, twins) = (any_piece(), kani::any());
            // Nobody adds one where another one is: see `Get::known`.
            let end = piece.at + u64::from(piece.len);
            let last = it.last_in(piece.at..end);
            kani::assume(last.is_none_or(|last| last == (piece.at..end)));
            let turn = it.turn;
            let is_new = it.add(piece, kani::any(), twins);
            assert!(known::may_turn(&was, &known::of(it), (turn, it.turn)));
            assert!(known::may_add(
                &was,
                (&piece, twins),
                (&known::of(it), is_new)
            ));
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn where_one_goes_is_known() {
        as_known(|it, was| {
            // See `Pieces::comes` for that.
            let (at, to) = (small_number(), kani::any_where(|to| *to != Where::Writing));
            let turn = it.turn;
            let piece = it.put(at, to);
            assert_eq!(it.turn, turn);
            assert!(known::may_put(&was, (at, to), (&known::of(it), &piece)));
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_forgotten_is_known() {
        as_known(|it, was| {
            let (at, bytes) = (small_number(), small_number()..small_number());
            kani::assume(bytes.start <= bytes.end);
            let turn = it.turn;
            match kani::any() {
                0u8 => {
                    it.done(at);
                    assert!(known::may_forget(&was, &(at..at + 1), &known::of(it)));
                    assert_eq!(it.turn, turn);
                    return;
                }
                1 => {
                    it.forget(at);
                    assert!(known::may_forget(&was, &(at..at + 1), &known::of(it)));
                }
                _ => {
                    it.forget_all(bytes.clone());
                    assert!(known::may_forget(&was, &bytes, &known::of(it)));
                }
            }
            assert!(known::may_turn(&was, &known::of(it), (turn, it.turn)));
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_comes_is_known() {
        as_known(|it, was| {
            let (at, len) = (small_number(), kani::any::<u8>().into());
            let turn = it.turn;
            let all = it.comes(at, len);
            assert!(known::may_come(
                &was,
                (at, len, turn),
                (&known::of(it), &all)
            ));
            assert_eq!(it.turn, turn);
        });
    }
}

/// What's known of all pieces after what's proven above, for the one that a byte is in that nothing
/// else is said of. Any of the others may be anywhere. As with [`super::ranges::known`], what each
/// of the above may do is said once, and the real one is proven to do nothing else.
#[cfg(kani)]
pub(super) mod known {
    use super::*;
    use crate::engine::whole::{anything, one, others};

    /// The one with the byte, if it's known, and where it is.
    pub type Its<H> = Option<(Piece<H>, Where)>;

    pub fn with<H: Ord + Copy>(piece: Its<H>) -> Pieces<H> {
        let its = piece.map(|(piece, place)| (piece.at, known(piece, place)));
        Pieces {
            all: BTreeMap::of([its, None, None]),
            turn: kani::any_where(|n| *n < 1 << 60),
            ..Pieces::default()
        }
    }

    /// Only this one, and it waits.
    pub fn waits<H: Ord + Copy>(piece: Piece<H>, rank: u8) -> Pieces<H> {
        Pieces {
            todo: BTreeSet::of([Some((rank, piece.at)), None, None]),
            ..with(Some((piece, Where::Todo)))
        }
    }

    /// These two that are somewhere, as proven of all above.
    pub fn both<H: Ord + Copy>([a, b]: [(Piece<H>, Where); 2]) -> Pieces<H> {
        kani::assume(a.0.at != b.0.at);
        let waits = |(p, place): &(Piece<H>, Where)| (*place == Where::Todo).then_some((0, p.at));
        let len = |of| waits(of).map_or(0, |_| u64::from(of.0.len));
        let entry = |(p, place): (Piece<H>, Where)| Some((p.at, known(p, place)));
        Pieces {
            todo: BTreeSet::of([waits(&a), waits(&b), None]),
            waiting: len(&a) + len(&b),
            all: BTreeMap::of([entry(a), entry(b), None]),
            ..Pieces::default()
        }
    }

    fn known<H>(piece: Piece<H>, place: Where) -> Known<H> {
        let rank = 0;
        Known { piece, place, rank }
    }

    pub fn its<H: Ord + Copy>(it: &Pieces<H>) -> Its<H> {
        let [one, ..] = it.all.each();
        one.map(|(_, k)| (k.piece, k.place))
    }

    /// The same of one that is as it really is.
    pub fn of<H: Ord + Copy>(it: &Pieces<H>) -> Its<H> {
        let its = |k: Option<&(u64, Known<H>)>| {
            let (at, k) = k?;
            assert!(*at == k.piece.at && is_right(&k.piece));
            covers(&k.piece).then_some((k.piece, k.place))
        };
        let [a, b, c] = it.all.each();
        let (a, b, c) = (its(a), its(b), its(c));
        let some = |a: &Its<H>| u8::from(a.is_some());
        assert!(some(&a) + some(&b) + some(&c) <= 1);
        a.or(b).or(c)
    }

    /// It's all of one file, and either this one or one of the others.
    pub fn is_right<H>(p: &Piece<H>) -> bool {
        let (of, end) = (one(), p.at.saturating_add(p.len.into()));
        let within = of.bytes.start <= p.at && end <= of.bytes.end;
        let its = p.file == of.file && p.start == of.bytes.start && within;
        others(p) || covers(p) && its
    }

    /// Whether the byte is in it.
    pub fn covers<H>(piece: &Piece<H>) -> bool {
        let at = one().byte;
        piece.at <= at && at - piece.at < u64::from(piece.len)
    }

    pub fn is_same<H>(a: &Piece<H>, b: &Piece<H>) -> bool {
        is_alike(a, b) && a.turn == b.turn
    }

    /// Whenever it's written. A hash at once, not byte by byte.
    fn is_alike<H>(a: &Piece<H>, b: &Piece<H>) -> bool {
        let same = match size_of::<H>() {
            32 => {
                let all =
                    |p: &Piece<H>| unsafe { std::mem::transmute_copy::<H, [u128; 2]>(&p.hash) };
                let (hash, other) = (all(a), all(b));
                hash[0] == other[0] && hash[1] == other[1]
            }
            size => {
                assert!(size == 1);
                let all = |p: &Piece<H>| unsafe { std::mem::transmute_copy::<H, u8>(&p.hash) };
                all(a) == all(b)
            }
        };
        same && a.len == b.len && a.at == b.at && a.file == b.file && a.start == b.start
    }

    fn are_same<H>(a: &Its<H>, b: &Its<H>) -> bool {
        match (a, b) {
            (Some((a, here)), Some((b, there))) => here == there && is_same(a, b),
            (None, None) => true,
            _ => false,
        }
    }

    fn is<H: Copy>(was: &Its<H>, at: u64) -> bool {
        was.is_some_and(|(piece, _)| piece.at == at)
    }

    fn at_place<H: Copy>(was: &Its<H>, place: Where) -> Its<H> {
        was.map(|(piece, _)| (piece, place))
    }

    /// Any of the places it can be.
    fn becomes<H: Ord + Copy>(it: &mut Pieces<H>, may: impl Fn(&Its<H>, &Its<H>) -> bool) {
        let was = its(it);
        let new = match kani::any() {
            true => at_place(&was, kani::any()),
            false => None,
        };
        kani::assume(may(&was, &new));
        it.all = with(new).all;
    }

    /// Any other one that's known.
    fn other<H: Ord + Copy>(at: u64) -> Piece<H> {
        let it = Piece { at, ..anything() };
        kani::assume(others(&it));
        it
    }

    pub fn may_be_at<H: Copy>(was: &Its<H>, at: u64, place: Option<Where>) -> bool {
        !is(was, at) || was.map(|(_, place)| place) == place
    }

    pub fn place<H: Ord + Copy>(it: &Pieces<H>, at: u64) -> Option<Where> {
        kani::any_where(|place| may_be_at(&its(it), at, *place))
    }

    pub fn may_be_last<H: Copy>(
        was: &Its<H>,
        bytes: &Range<u64>,
        last: &Option<Range<u64>>,
    ) -> bool {
        let its = was.map(|(piece, _)| piece.at..piece.at + u64::from(piece.len));
        let within = |r: &Range<u64>| r.start < bytes.end && bytes.start < r.end;
        let Some(last) = last else {
            return !its.is_some_and(|its| within(&its));
        };
        // None of the others has the byte, or any that this one has.
        let is_its = its.as_ref() == Some(last);
        within(last)
            && (is_its || !last.contains(&one().byte))
            && (is_its || its.as_ref() != Some(bytes))
    }

    /// A sender cuts a file in the same way each time, unless it's another one by now. So of each piece
    /// all is here, or nothing.
    pub static mut AS_BEFORE: bool = false;

    pub fn last_in<H: Ord + Copy>(it: &Pieces<H>, bytes: Range<u64>) -> Option<Range<u64>> {
        let last = kani::any::<bool>().then_some(kani::any()..kani::any());
        kani::assume(may_be_last(&its(it), &bytes, &last));
        kani::assume(unsafe { !AS_BEFORE } || last.is_none() || last.as_ref() == Some(&bytes));
        last
    }

    pub fn may_count<H: Copy>(was: &Its<H>, n: usize, waiting: u64) -> bool {
        let todo = was.filter(|(_, place)| *place == Where::Todo);
        (n > 0 || was.is_none()) && todo.is_none_or(|(piece, _)| waiting >= u64::from(piece.len))
    }

    /// There are no others.
    pub static mut ALONE: bool = false;

    pub fn len<H: Ord + Copy>(it: &Pieces<H>) -> usize {
        let is = |n: usize| unsafe { !ALONE } || n == usize::from(its(it).is_some());
        kani::any_where(|n| may_count(&its(it), *n, u64::MAX) && is(*n))
    }

    pub fn is_empty<H: Ord + Copy>(it: &Pieces<H>) -> bool {
        len(it) == 0
    }

    pub fn waiting<H: Ord + Copy>(it: &Pieces<H>) -> u64 {
        kani::any_where(|n| may_count(&its(it), 1, *n))
    }

    /// Without those, it's as before: or it's the next of its content that has to come.
    pub fn may_forget<H: Copy>(was: &Its<H>, those: &Range<u64>, new: &Its<H>) -> bool {
        if was.is_some_and(|(piece, _)| those.contains(&piece.at)) {
            return new.is_none();
        }
        let twin = was.is_some_and(|(_, place)| place == Where::Twin);
        are_same(was, new) || twin && are_same(&at_place(was, Where::Todo), new)
    }

    /// If one isn't wanted any more that was being written, it's another turn after that. That's one
    /// for each, and never are more forgotten at a time than there's memory for.
    pub fn may_turn<H: Copy>(was: &Its<H>, new: &Its<H>, (before, after): (u64, u64)) -> bool {
        let writes = |its: &Its<H>| its.is_some_and(|(_, place)| place == Where::Writing);
        let later = before < after && after - before < 1 << 32;
        later || before == after && (!writes(was) || writes(new))
    }

    fn turns<H: Ord + Copy>(it: &mut Pieces<H>, was: &Its<H>) {
        it.turn = kani::any_where(|turn| may_turn(was, &its(it), (it.turn, *turn)));
    }

    pub fn done<H: Ord + Copy>(it: &mut Pieces<H>, at: u64) {
        becomes(it, |was, new| may_forget(was, &(at..at + 1), new));
    }

    pub fn forget<H: Ord + Copy>(it: &mut Pieces<H>, at: u64) {
        let was = its(it);
        done(it, at);
        turns(it, &was);
    }

    pub fn forget_all<H: Ord + Copy>(it: &mut Pieces<H>, bytes: Range<u64>) {
        assert!(bytes.start <= bytes.end, "a range that runs backwards");
        let was = its(it);
        becomes(it, |was, new| may_forget(was, &bytes, new));
        turns(it, &was);
    }

    /// Where a new one is, after the one that began there was forgotten.
    pub fn may_add<H: Copy>(
        was: &Its<H>,
        (piece, twins): (&Piece<H>, bool),
        (new, is_new): (&Its<H>, bool),
    ) -> bool {
        let place = if is_new { Where::Seeking } else { Where::Twin };
        let its = Some((*piece, place));
        (twins || is_new)
            && match covers(piece) {
                true => are_same(&its, new),
                false => may_forget(was, &(piece.at..piece.at + 1), new),
            }
    }

    pub fn add<H: Ord + Copy>(it: &mut Pieces<H>, piece: Piece<H>, _: u8, twins: bool) -> bool {
        let is_new = !twins || kani::any();
        if covers(&piece) {
            assert!(
                its(it).is_none_or(|(old, _)| old.at == piece.at),
                "one byte is in two pieces"
            );
            let (was, place) = (its(it), if is_new { Where::Seeking } else { Where::Twin });
            it.all = with(Some((piece, place))).all;
            turns(it, &was);
        } else {
            forget(it, piece.at);
        }
        is_new
    }

    pub fn may_put<H: Copy>(
        was: &Its<H>,
        (at, to): (u64, Where),
        (new, piece): (&Its<H>, &Option<Piece<H>>),
    ) -> bool {
        if is(was, at) {
            let its = was
                .zip(*piece)
                .is_some_and(|((its, _), piece)| is_same(&its, &piece));
            return its && are_same(&at_place(was, to), new);
        }
        are_same(was, new) && piece.is_none_or(|piece| piece.at == at && others(&piece))
    }

    pub fn put<H: Ord + Copy>(it: &mut Pieces<H>, at: u64, to: Where) -> Option<Piece<H>> {
        assert!(to != Where::Writing);
        let was = its(it);
        if is(&was, at) {
            it.all = with(at_place(&was, to)).all;
            return was.map(|(piece, _)| piece);
        }
        kani::any::<bool>().then(|| other(at))
    }

    /// Those with the same content as one that came are written, and nothing else is.
    pub fn may_come<H: Copy>(
        was: &Its<H>,
        (at, len, turn): (u64, u32, u64),
        (new, all): (&Its<H>, &[Piece<H>]),
    ) -> bool {
        // It's something else, or it's being written already.
        let wrong = |(piece, place): (Piece<H>, Where)| piece.len != len || place == Where::Writing;
        let (ours, wrong) = (is(was, at), was.is_some_and(wrong));
        let mut comes = false;
        for (n, piece) in all.iter().enumerate() {
            let its = was.is_some_and(|(its, _)| is_alike(&its, piece));
            if (n == 0) != (piece.at == at) || !its && !others(piece) || piece.turn != turn {
                return false;
            }
            comes |= its;
        }
        let twin = was.is_some_and(|(_, place)| place == Where::Twin);
        let now = match was {
            Some((its, _)) if comes => Some((Piece { turn, ..*its }, Where::Writing)),
            was => *was,
        };
        are_same(&now, new) && if ours { comes != wrong } else { !comes || twin }
    }

    /// For how many places something is that comes: each number of them is looked at by itself.
    pub static mut PLACES: usize = 1;

    pub fn comes<H: Ord + Copy>(it: &mut Pieces<H>, at: u64, len: u32) -> Vec<Piece<H>> {
        let (was, turn) = (its(it), it.turn);
        let now = |piece| Piece { turn, ..piece };
        let mut some = |ours: bool, at: u64| match was.filter(|_| ours) {
            Some((piece, _)) => now(piece),
            None => now(other(at)),
        };
        let first = some(is(&was, at), at);
        let all = match unsafe { PLACES } {
            0 => vec![],
            1 => vec![first],
            _ => vec![first, some(!is(&was, at) && kani::any(), kani::any())],
        };
        let new = match kani::any() {
            true => was.map(|(piece, _)| (now(piece), Where::Writing)),
            false => was,
        };
        kani::assume(may_come(&was, (at, len, turn), (&new, &all)));
        it.all = with(new).all;
        all
    }

    pub fn may_be_written<H: Copy>(was: &Its<H>, piece: &Piece<H>, is_written: bool) -> bool {
        match was.filter(|(its, _)| its.at == piece.at) {
            Some((its, place)) => is_written == (place == Where::Writing && is_same(&its, piece)),
            None => !is_written || others(piece),
        }
    }

    pub fn is_written<H: Ord + Copy>(it: &Pieces<H>, piece: &Piece<H>) -> bool {
        kani::any_where(|is| may_be_written(&its(it), piece, *is))
    }
}
