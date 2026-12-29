//! Sets of numbers that mostly follow each other: which bytes of a transfer are here, which of its
//! files are done. However many those are, they take no more room than there are gaps between them.

#[cfg(kani)]
use super::small::BTreeMap;
use serde::{Deserialize, Serialize};
#[cfg(not(kani))]
use std::collections::BTreeMap;
use std::ops::Range;

/// Of what someone else says, no more separate parts are noted. Who says something else each time
/// isn't worth more memory, and what isn't noted is only asked for or shown a little worse.
pub const NOTED: usize = if cfg!(kani) { 2 } else { 1 << 17 };

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Vec<(u64, u64)>", into = "Vec<(u64, u64)>")]
pub struct Ranges {
    /// Where each starts, and where it ends. None is empty, and none touches the next.
    all: BTreeMap<u64, u64>,
    count: u64,
}

impl From<Vec<(u64, u64)>> for Ranges {
    fn from(all: Vec<(u64, u64)>) -> Self {
        all.into_iter().map(|(from, to)| from..to).collect()
    }
}

impl From<Range<u64>> for Ranges {
    fn from(r: Range<u64>) -> Self {
        std::iter::once(r).collect()
    }
}

impl From<Ranges> for Vec<(u64, u64)> {
    fn from(it: Ranges) -> Self {
        it.all.into_iter().collect()
    }
}

impl FromIterator<Range<u64>> for Ranges {
    fn from_iter<T: IntoIterator<Item = Range<u64>>>(all: T) -> Self {
        let mut it = Self::default();
        all.into_iter().for_each(|r| it.insert(r));
        it
    }
}

impl Ranges {
    /// How many numbers there are.
    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// How many ranges that is.
    pub fn parts(&self) -> usize {
        self.all.len()
    }

    /// The one that `at` is in.
    fn around(&self, at: u64) -> Option<Range<u64>> {
        let (&from, &to) = self.all.range(..=at).next_back()?;
        (at < to).then_some(from..to)
    }

    pub fn has(&self, at: u64) -> bool {
        self.around(at).is_some()
    }

    /// Whether all of these are in it.
    pub fn has_all(&self, r: Range<u64>) -> bool {
        r.is_empty() || self.around(r.start).is_some_and(|in_it| r.end <= in_it.end)
    }

    /// Whether any of these is.
    pub fn has_some(&self, r: Range<u64>) -> bool {
        self.next(r.start).is_some_and(|some| some.start < r.end)
    }

    /// The first at or after `from` that isn't in it.
    pub fn next_missing(&self, from: u64) -> u64 {
        self.around(from).map_or(from, |r| r.end)
    }

    /// The first range at or after `from`, or what's left of the one that's in.
    pub fn next(&self, from: u64) -> Option<Range<u64>> {
        if let Some(r) = self.around(from) {
            return Some(from..r.end);
        }
        self.all.range(from..).next().map(|(from, to)| *from..*to)
    }

    pub fn iter(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.within(0..u64::MAX)
    }

    /// Those of these that are in it.
    pub fn within(&self, r: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let mut at = r.start;
        std::iter::from_fn(move || {
            let next = self.next(at).filter(|n| n.start < r.end)?;
            at = next.end;
            Some(next.start..next.end.min(r.end))
        })
    }

    /// Those of these that aren't. For the proofs one of them is enough: see [`known::next`].
    pub fn missing(&self, r: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        #[cfg(kani)]
        return known::gap(self, r).into_iter();
        #[cfg(not(kani))]
        self.gaps(r)
    }

    fn gaps(&self, r: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let mut at = r.start;
        std::iter::from_fn(move || {
            let from = self.next_missing(at);
            let to = self.next(from).map_or(r.end, |n| n.start.min(r.end));
            at = to;
            (from < to).then_some(from..to)
        })
    }

    /// Those of these that are in none of them.
    pub fn without(r: Range<u64>, them: &[&Ranges]) -> Ranges {
        let mut some = Ranges::from(r.clone());
        for one in them {
            one.within(r.clone()).for_each(|r| some.remove(r));
        }
        some
    }

    pub fn count_in(&self, r: Range<u64>) -> u64 {
        self.within(r).map(|r| r.end - r.start).sum()
    }

    pub fn insert(&mut self, r: Range<u64>) {
        if r.is_empty() || self.has_all(r.clone()) {
            return;
        }
        let mut new = r;
        // Those it overlaps or touches become one with it.
        while let Some((&from, &to)) = self.all.range(..=new.end).next_back() {
            if to < new.start {
                break;
            }
            self.all.remove(&from);
            self.count -= to - from;
            new = new.start.min(from)..new.end.max(to);
        }
        self.count += new.end - new.start;
        self.all.insert(new.start, new.end);
    }

    /// Nothing more is noted of what someone says.
    pub fn is_full(&self) -> bool {
        self.parts() >= NOTED
    }

    /// Someone else says so.
    pub fn note(&mut self, new: Range<u64>) {
        if !self.is_full() || self.has(new.start.saturating_sub(1)) {
            self.insert(new);
        }
    }

    /// Someone else says that it isn't so any more. With too many parts none are left.
    pub fn unnote(&mut self, r: Range<u64>) {
        if self.is_full() {
            *self = Self::default();
        }
        self.remove(r);
    }

    pub fn remove(&mut self, r: Range<u64>) {
        while let Some((&from, &to)) = self.all.range(..r.end).next_back() {
            if r.is_empty() || to <= r.start {
                break;
            }
            self.all.remove(&from);
            self.count -= to - from;
            for left in [from..r.start.min(to), r.end.max(from)..to] {
                if !left.is_empty() {
                    self.count += left.end - left.start;
                    self.all.insert(left.start, left.end);
                }
            }
        }
    }
}

/// The first of the numbers before `end` that are in none of these sets, and those that follow it. If
/// it's to be `of` one, only those.
pub fn first_in_none(not: &[&Ranges], of: Option<&Ranges>, end: u64) -> Option<Range<u64>> {
    let mut at = 0;
    let of_it = loop {
        let next = not.iter().fold(at, |at, set| set.next_missing(at));
        let of_it = match of {
            Some(of) => of.next(next)?,
            None => next..end,
        };
        if of_it.start == at {
            break of_it;
        }
        at = of_it.start;
    };
    let first = |set: &&Ranges| set.next(at).map_or(end, |r| r.start);
    let to = not.iter().map(first).fold(end.min(of_it.end), u64::min);
    (at < to).then_some(at..to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// It's the same as a set of all the numbers, whatever is done with it.
    #[test]
    fn it_is_a_set() {
        let mut last = 7u64;
        let mut dice = |sides: u64| {
            last ^= last << 13;
            last ^= last >> 7;
            last ^= last << 17;
            last % sides
        };
        let (mut some, mut all) = (Ranges::default(), BTreeSet::new());
        for _ in 0..5000 {
            let (from, len) = (dice(60), dice(9));
            let r = from..from + len;
            if dice(5) < 3 {
                some.insert(r.clone());
                all.extend(r.clone());
            } else {
                some.remove(r.clone());
                all.retain(|n| !r.contains(n));
            }
            assert_eq!(
                Vec::from_iter(some.iter().flatten()),
                Vec::from_iter(all.iter().copied())
            );
            assert_eq!(some.count(), all.len() as u64);
            let parts = all.iter().filter(|n| **n == 0 || !all.contains(&(**n - 1)));
            assert_eq!(some.parts(), parts.count());
            assert_eq!(some.has_all(r.clone()), r.clone().all(|n| all.contains(&n)));
            let (inside, outside): (Vec<_>, Vec<_>) = r.clone().partition(|n| all.contains(n));
            assert_eq!(Vec::from_iter(some.within(r.clone()).flatten()), inside);
            assert_eq!(Vec::from_iter(some.missing(r.clone()).flatten()), outside);
            assert_eq!(
                some.next_missing(from),
                (from..).find(|n| !all.contains(n)).unwrap()
            );
            assert_eq!(
                some.next(from).map(|r| r.start),
                all.range(from..).next().copied()
            );
            let saved: Vec<_> = some.clone().into();
            assert_eq!(Ranges::from(saved), some);
        }
    }
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::whole::{any_small_one, small_number};

    /// Any set of two parts, one or none. What's done with one never looks further than the next, but
    /// where a range covers several.
    fn some(number: fn() -> u64) -> Ranges {
        let (first, second) = (number()..number(), number()..number());
        kani::assume(first.start < first.end && first.end < second.start);
        kani::assume(second.start < second.end);
        let one = |r: Range<u64>| kani::any::<bool>().then_some((r.start, r.end));
        let (first, second) = (one(first), one(second));
        let long = |r: Option<(u64, u64)>| r.map_or(0, |(from, to)| to - from);
        Ranges {
            count: long(first) + long(second),
            all: BTreeMap::of([first, second, None]),
        }
    }

    fn any() -> Range<u64> {
        kani::any()..kani::any()
    }

    /// None is empty or touches the next.
    fn are_apart(it: &Ranges) {
        for (from, to) in &it.all {
            assert!(from < to);
            assert!(it.all.range(from + 1..=*to).next().is_none());
        }
    }

    /// Sums are hard to prove things about: small ones have to do.
    #[kani::proof]
    #[kani::unwind(4)]
    fn they_are_counted() {
        let (mut it, r) = (some(small_number), small_number()..small_number());
        match kani::any() {
            true => it.insert(r),
            false => it.remove(r),
        }
        let all = it.all.iter().map(|(from, to)| to - from);
        assert_eq!(it.count, all.sum::<u64>());
    }

    /// Whatever number is looked at, before and after: that's enough for all of them.
    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_put_in_is_in_it_and_nothing_else() {
        let (mut it, r, at) = (some(kani::any), any(), kani::any());
        let was = it.has(at);
        it.insert(r.clone());
        assert_eq!(it.has(at), was || r.contains(&at));
        are_apart(&it);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_taken_out_is_not_and_everything_else_is() {
        let (mut it, r, at) = (some(kani::any), any(), kani::any());
        let was = it.has(at);
        it.remove(r.clone());
        assert_eq!(it.has(at), was && !r.contains(&at));
        are_apart(&it);
    }

    /// What's found is the first there is.
    #[kani::proof]
    #[kani::unwind(4)]
    fn nothing_is_passed_over() {
        let (it, from, at): (_, u64, u64) = (some(kani::any), kani::any(), kani::any());
        let missing = it.next_missing(from);
        assert!(missing >= from && !it.has(missing));
        assert!(!(from..missing).contains(&at) || it.has(at));
        match it.next(from) {
            Some(r) => {
                assert!(from <= r.start && r.start < r.end && !it.has(r.end));
                assert!(!(from..r.start).contains(&at) || !it.has(at));
                assert!(!r.contains(&at) || it.has(at));
            }
            None => assert!(at < from || !it.has(at)),
        }
        let r = any();
        if it.has_all(r.clone()) {
            assert!(!r.contains(&at) || it.has(at));
        } else {
            assert!(r.contains(&it.next_missing(r.start)));
        }
    }

    /// Those of a range that are in it and those that aren't are together all of it, each once.
    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_in_it_and_what_is_not_are_all() {
        let (it, r, at) = (some(kani::any), any(), kani::any());
        let is_in = |all: &mut dyn Iterator<Item = Range<u64>>| {
            let (mut times, mut last) = (0, r.start);
            for part in all {
                assert!(last <= part.start && part.start < part.end && part.end <= r.end);
                times += u32::from(part.contains(&at));
                last = part.end;
            }
            times
        };
        let wanted = r.contains(&at);
        let has = is_in(&mut it.within(r.clone()));
        assert_eq!(has, u32::from(wanted && it.has(at)));
        let not = is_in(&mut it.gaps(r.clone()));
        assert_eq!(not, u32::from(wanted && !it.has(at)));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn those_in_none_are_left() {
        let (a, b, r, at) = (one(kani::any), one(kani::any), any(), kani::any());
        let left = Ranges::without(r.clone(), &[&a, &b]);
        assert_eq!(left.has(at), r.contains(&at) && !a.has(at) && !b.has(at));
    }

    /// Whatever the set is, and whatever is done with it: what's known of it afterwards is what
    /// [`known`] allows. So what's proven with that is so for the real one. Nothing is done with
    /// the numbers but to compare them, and there are few of them: so small ones do for all.
    fn as_known(does: impl FnOnce(&mut Ranges, Ranges, Range<u64>)) {
        any_small_one();
        let mut it = some(small_number);
        let was = known::of(&it);
        does(&mut it, was, small_number()..small_number());
        kani::cover!(true, "it can get this far");
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_asked_of_it_is_known() {
        as_known(|it, was, r| {
            let at = r.start;
            assert!(known::may_have(&was, at, it.has(at)));
            assert!(known::may_have_all(&was, &r, it.has_all(r.clone())));
            assert!(known::may_have_some(&was, &r, it.has_some(r.clone())));
            assert!(known::may_miss(&was, at, it.next_missing(at)));
            assert!(known::may_be_next(&was, at, &it.next(at)));
            assert!(known::may_count(&was, it.count()));
            assert!(it.is_empty() == (it.count() == 0));
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_missing_is_known() {
        as_known(|it, was, r| {
            it.gaps(r.clone())
                .for_each(|gap| assert!(known::may_be_gap(&was, &r, &gap)));
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_put_in_is_known() {
        as_known(|it, was, r| match kani::any() {
            true => {
                it.insert(r.clone());
                assert!(known::may_insert(&was, &r, &known::of(it)));
            }
            false => {
                it.note(r.clone());
                assert!(known::may_note(&was, &r, &known::of(it)));
            }
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_taken_out_is_known() {
        as_known(|it, was, r| match kani::any() {
            true => {
                it.remove(r.clone());
                assert!(known::may_remove(&was, &r, &known::of(it)));
            }
            false => {
                it.unnote(r.clone());
                assert!(known::may_unnote(&was, &r, &known::of(it)));
            }
        });
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn what_is_in_none_is_known() {
        any_small_one();
        let (a, b) = (one(small_number), one(small_number));
        let r = small_number()..small_number();
        let known = (known::of(&a), known::of(&b));
        let left = known::of(&Ranges::without(r.clone(), &[&a, &b]));
        assert!(known::may_be_without(&r, &[&known.0, &known.1], &left));
    }

    /// One part, or none.
    fn one(number: fn() -> u64) -> Ranges {
        let r = number()..number();
        let all = (r.start < r.end).then_some((r.start, r.end));
        Ranges {
            count: r.end.saturating_sub(r.start),
            all: BTreeMap::of([all, None, None]),
        }
    }

    /// The same as [`Ranges::next_missing`] and [`Ranges::next`] of [`one`], in fewer words.
    fn missing_after(it: &Ranges, at: u64) -> u64 {
        match it.all.each()[0] {
            Some(&(from, to)) if from <= at && at < to => to,
            _ => at,
        }
    }

    fn next_after(it: &Ranges, at: u64) -> Option<Range<u64>> {
        let (from, to) = *it.all.each()[0]?;
        (at < to).then_some(from.max(at)..to)
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn one_part_is_as_simple() {
        let (it, at) = (one(kani::any), kani::any());
        assert!(
            it.next_missing(at) == missing_after(&it, at) && it.next(at) == next_after(&it, at)
        );
        kani::cover!(it.next(at).is_some_and(|r| r.start > at));
    }

    /// Only their order matters, and there are fewer of them.
    fn few() -> u64 {
        (kani::any::<u8>() % 32).into()
    }

    /// None that should be found is passed over, and all that's found should be: whichever number is
    /// looked at. Of `N` sets: with fewer it's as if some were empty.
    fn the_first_is_found<const N: usize>(of: Option<&Ranges>) {
        let (all, end, at): ([_; N], _, _) = (std::array::from_fn(|_| one(few)), few(), few());
        let not = all.each_ref();
        let is = at < end && !not.iter().any(|set| set.has(at)) && of.is_none_or(|of| of.has(at));
        let first = first_in_none(&not, of, end);
        kani::cover!(first.is_none());
        match first {
            Some(r) => {
                kani::cover!(r.start > 0 && r.end < end);
                assert!(r.start < r.end && r.end <= end);
                assert!(!is || at >= r.start);
                assert!(!r.contains(&at) || is);
            }
            None => assert!(!is),
        }
    }

    /// That's the same for two numbers, and how many sets there are doesn't matter to it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn what_is_found_first_is_known() {
        any_small_one();
        let [a, b, of] = [(); 3].map(|_| one(small_number));
        let (of, end) = (kani::any::<bool>().then_some(&of), small_number());
        let first = first_in_none(&[&a, &b], of, end);
        let (a, b, of) = (known::of(&a), known::of(&b), of.map(known::of));
        assert!(known::may_be_first((&[&a, &b], of.as_ref(), end), &first));
        kani::cover!(first.is_some());
    }

    #[kani::proof]
    #[kani::unwind(9)]
    #[kani::stub(Ranges::next_missing, missing_after)]
    #[kani::stub(Ranges::next, next_after)]
    fn the_first_in_no_set_is_found() {
        the_first_is_found::<7>(None);
    }

    #[kani::proof]
    #[kani::unwind(9)]
    #[kani::stub(Ranges::next_missing, missing_after)]
    #[kani::stub(Ranges::next, next_after)]
    fn the_first_of_one_in_no_other_is_found() {
        the_first_is_found::<5>(Some(&one(few)));
    }
}

/// What's known of a set after what's proven above, for two numbers and one range of them that
/// nothing else is said of. That's enough to prove something for all there are, however large the set
/// is: it stands for any set that's the same there. What each of the above may do to it is said once:
/// whatever that allows is looked at, and the real one is proven to do nothing else.
#[cfg(kani)]
pub(super) mod known {
    use super::*;
    use crate::engine::whole::one;

    /// Whether the number of the file is in it, that of the byte, all bytes of the file, and any.
    const FILE: u64 = 1;
    const BYTE: u64 = 2;
    const ALL: u64 = 4;
    const SOME: u64 = 8;
    /// Nothing more is noted.
    const FULL: u64 = 16;

    fn is(it: &Ranges, bit: u64) -> bool {
        it.count & bit != 0
    }

    pub fn has_file(it: &Ranges) -> bool {
        is(it, FILE)
    }

    pub fn has_byte(it: &Ranges) -> bool {
        is(it, BYTE)
    }

    pub fn has_every(it: &Ranges) -> bool {
        is(it, ALL)
    }

    /// What's so for both numbers, if they're in it or aren't.
    fn both(it: &Ranges, so: impl Fn(u64, bool) -> bool) -> bool {
        so(one().file, is(it, FILE)) & so(one().byte, is(it, BYTE))
    }

    pub fn is_in(at: u64, r: &Range<u64>) -> bool {
        r.start <= at && at < r.end
    }

    fn covers(r: &Range<u64>, all: &Range<u64>) -> bool {
        r.start <= all.start && all.end <= r.end
    }

    fn apart(r: &Range<u64>, all: &Range<u64>) -> bool {
        r.start >= r.end || r.end <= all.start || all.end <= r.start
    }

    /// Those that there can be.
    fn is_sound(it: &Ranges) -> bool {
        let (all, some, bytes) = (is(it, ALL), is(it, SOME), &one().bytes);
        let same = one().file != one().byte || is(it, FILE) == is(it, BYTE);
        // Of nothing, neither.
        let nothing = bytes.start >= bytes.end;
        same & if nothing { !all & !some } else { !all | some }
            & both(it, |at, is| {
                !is_in(at, bytes) || if is { some } else { !all }
            })
    }

    /// The same for one that is as it really is.
    pub fn of(it: &Ranges) -> Ranges {
        let Range { start, end } = one().bytes;
        let some = start < end && it.next(start).is_some_and(|r| r.start < end);
        let all = start < end && it.has_all(start..end);
        let bit = |is: bool, bit: u64| if is { bit } else { 0 };
        let has = bit(it.has(one().file), FILE) | bit(it.has(one().byte), BYTE);
        let known = Ranges {
            all: BTreeMap::default(),
            count: has | bit(all, ALL) | bit(some, SOME) | bit(it.is_full(), FULL),
        };
        assert!(is_sound(&known));
        known
    }

    pub fn any() -> Ranges {
        let it = Ranges {
            all: BTreeMap::default(),
            count: kani::any_where(|bits| *bits < 2 * FULL),
        };
        kani::assume(is_sound(&it));
        it
    }

    fn becomes(it: &mut Ranges, may: impl Fn(&Ranges, &Ranges) -> bool) {
        let new = any();
        kani::assume(may(it, &new));
        *it = new;
    }

    pub fn may_have(it: &Ranges, at: u64, has: bool) -> bool {
        both(it, |its, is| its != at || is == has)
            & (!is_in(at, &one().bytes) || if has { is(it, SOME) } else { !is(it, ALL) })
    }

    pub fn has(it: &Ranges, at: u64) -> bool {
        kani::any_where(|has| may_have(it, at, *has))
    }

    pub fn may_have_all(it: &Ranges, r: &Range<u64>, has: bool) -> bool {
        if r.start >= r.end {
            return has;
        }
        let (its, single) = (&one().bytes, r.end - r.start == 1);
        let there = its.start < its.end;
        both(it, |at, is| {
            !is_in(at, r) || if has { is } else { !single || !is }
        }) & if has {
            (!there || !covers(r, its) || is(it, ALL)) & (apart(r, its) || is(it, SOME) || !there)
        } else {
            !is(it, ALL) || !covers(its, r)
        }
    }

    pub fn has_all(it: &Ranges, r: Range<u64>) -> bool {
        kani::any_where(|has| may_have_all(it, &r, *has))
    }

    pub fn may_have_some(it: &Ranges, r: &Range<u64>, has: bool) -> bool {
        has || !(is_in(one().file, r) && is(it, FILE) || is_in(one().byte, r) && is(it, BYTE))
    }

    pub fn has_some(it: &Ranges, r: Range<u64>) -> bool {
        let apart = unsafe { crate::engine::pieces::known::AS_BEFORE };
        kani::any_where(|has| may_have_some(it, &r, *has) && !(*has && apart))
    }

    pub fn may_insert(was: &Ranges, r: &Range<u64>, new: &Ranges) -> bool {
        let its = &one().bytes;
        let there = its.start < its.end;
        let (misses, all) = (!there || apart(r, its), there && covers(r, its));
        both(was, |at, was| {
            both(new, |its, is| its != at || is == (was || is_in(at, r)))
        }) & (is(new, SOME) == (is(was, SOME) || !misses))
            & (!is(was, ALL) && !all || is(new, ALL))
            & (!is(new, ALL) || is(was, ALL) || !misses)
    }

    pub fn insert(it: &mut Ranges, r: Range<u64>) {
        becomes(it, |was, new| may_insert(was, &r, new));
    }

    pub fn may_remove(was: &Ranges, r: &Range<u64>, new: &Ranges) -> bool {
        let its = &one().bytes;
        let (misses, all) = (apart(r, its), covers(r, its));
        both(was, |at, was| {
            both(new, |its, is| its != at || is == (was && !is_in(at, r)))
        }) & (is(new, ALL) == (is(was, ALL) && misses))
            & (!is(new, SOME) || is(was, SOME) && !all)
            & (!is(was, SOME) || !misses || is(new, SOME))
    }

    pub fn remove(it: &mut Ranges, r: Range<u64>) {
        becomes(it, |was, new| may_remove(was, &r, new));
    }

    pub fn may_miss(it: &Ranges, from: u64, to: u64) -> bool {
        let r = from..to;
        from <= to && may_have(it, to, false) && may_have_all(it, &r, true)
    }

    pub fn next_missing(it: &Ranges, from: u64) -> u64 {
        kani::any_where(|to| may_miss(it, from, *to))
    }

    /// Of no more than three.
    pub fn may_be_without(r: &Range<u64>, them: &[&Ranges], left: &Ranges) -> bool {
        let is_out = |n: usize, bit: u64| them.get(n).is_some_and(|it| is(it, bit));
        let is_left = |at: u64, bit: u64| {
            is_in(at, r) && !is_out(0, bit) && !is_out(1, bit) && !is_out(2, bit)
        };
        assert!(them.len() <= 3);
        is(left, FILE) == is_left(one().file, FILE) && is(left, BYTE) == is_left(one().byte, BYTE)
    }

    pub fn without(r: Range<u64>, them: &[&Ranges]) -> Ranges {
        let left = any();
        kani::assume(may_be_without(&r, them, &left));
        left
    }

    pub fn may_be_first(
        (not, of, end): (&[&Ranges], Option<&Ranges>, u64),
        first: &Option<Range<u64>>,
    ) -> bool {
        let is_out = |n: usize, bit: u64| not.get(n).is_some_and(|it| is(it, bit));
        let is_out = |bit: u64| {
            let some = is_out(0, bit) || is_out(1, bit) || is_out(2, bit) || is_out(3, bit);
            some || is_out(4, bit) || is_out(5, bit) || is_out(6, bit)
        };
        assert!(not.len() <= 7);
        let may = |at: u64, bit: u64| {
            let its = at < end && !is_out(bit) && of.is_none_or(|of| is(of, bit));
            match first {
                Some(r) => (its || !is_in(at, r)) && (!its || at >= r.start),
                None => !its,
            }
        };
        let right = |r: &Range<u64>| r.start < r.end && r.end <= end;
        first.as_ref().is_none_or(right) && may(one().file, FILE) && may(one().byte, BYTE)
    }

    pub fn first_in_none(not: &[&Ranges], of: Option<&Ranges>, end: u64) -> Option<Range<u64>> {
        let first = some_range();
        kani::assume(may_be_first((not, of, end), &first));
        first
    }

    fn some_range() -> Option<Range<u64>> {
        let r = kani::any()..kani::any();
        kani::any::<bool>().then_some(r)
    }

    /// The first one from there on, or what's left of the one that's in.
    pub fn may_be_next(it: &Ranges, from: u64, next: &Option<Range<u64>>) -> bool {
        let (its, end) = (&one().bytes, next.as_ref().map(|r| r.start));
        // Nothing's in it before that.
        let is_passed = |at: u64| from <= at && end.is_none_or(|end| at < end);
        let any_passed = from < its.end && end.is_none_or(|end| its.start < end && from < end);
        let all_passed = from <= its.start && end.is_none_or(|end| its.end <= end);
        let none = both(it, |at, is| !is_passed(at) || !is)
            && (!is(it, ALL) || !any_passed)
            && (!is(it, SOME) || !all_passed);
        none && next.as_ref().is_none_or(|r| {
            let more = r.start < r.end && may_have_all(it, r, true);
            from <= r.start && more && may_have(it, r.end, false)
        })
    }

    /// Which sets are being gone through part by part: one, and maybe another one for each part of it.
    static mut WALKS: [Option<*const Ranges>; 2] = [None; 2];

    /// Whatever is done with one part after the other, each time that's a step of its own from any
    /// state to the next: so any one part is enough.
    pub fn next(it: &Ranges, from: u64) -> Option<Range<u64>> {
        let [a, b] = unsafe { &mut *std::ptr::addr_of_mut!(WALKS) };
        let is = |walk: &Option<*const Ranges>| walk.is_some_and(|was| std::ptr::eq(was, it));
        if is(a) || is(b) {
            *if is(a) { a } else { b } = None;
            assert!(
                from > 0,
                "it's gone through once more, and wasn't to its end"
            );
            kani::assume(may_be_next(it, from, &None));
            return None;
        }
        // One that had nothing in it may still be noted there. If one is forgotten that isn't at its
        // end, it gets more parts than one, whatever those are.
        *if a.is_none() { a } else { b } = Some(it);
        part(it, from)
    }

    /// Any one from there on, but for those that it's about: they aren't passed over.
    pub fn part(it: &Ranges, from: u64) -> Option<Range<u64>> {
        let next = some_range();
        kani::assume(may_be_next(it, from, &next));
        next
    }

    pub fn may_be_gap(it: &Ranges, r: &Range<u64>, gap: &Range<u64>) -> bool {
        let within = r.start <= gap.start && gap.start < gap.end && gap.end <= r.end;
        let its = &one().bytes;
        within
            && both(it, |at, is| !is || !is_in(at, gap))
            && (!is(it, ALL) || apart(gap, its))
            && (!is(it, SOME) || !covers(gap, its))
    }

    /// Some of these that aren't in it.
    pub fn gap(it: &Ranges, r: Range<u64>) -> Option<Range<u64>> {
        let gap = some_range();
        kani::assume(gap.as_ref().is_none_or(|gap| may_be_gap(it, &r, gap)));
        gap
    }

    pub fn is_full(it: &Ranges) -> bool {
        is(it, FULL)
    }

    /// If it's full, that may be left out.
    pub fn may_note(was: &Ranges, r: &Range<u64>, new: &Ranges) -> bool {
        may_insert(was, r, new) || is(was, FULL) && was.count == new.count
    }

    pub fn note(it: &mut Ranges, r: Range<u64>) {
        becomes(it, |was, new| may_note(was, &r, new));
    }

    pub fn may_unnote(was: &Ranges, r: &Range<u64>, new: &Ranges) -> bool {
        may_remove(was, r, new) || is(was, FULL) && new.count == 0
    }

    pub fn unnote(it: &mut Ranges, r: Range<u64>) {
        becomes(it, |was, new| may_unnote(was, &r, new));
    }

    pub fn may_count(it: &Ranges, n: u64) -> bool {
        n > 0 || it.count & (FILE | BYTE | SOME | FULL) == 0
    }

    pub fn count(it: &Ranges) -> u64 {
        kani::any_where(|n| may_count(it, *n))
    }

    pub fn is_empty(it: &Ranges) -> bool {
        count(it) == 0
    }
}
