//! Sets of numbers that mostly follow each other: which bytes of a transfer are here, which of its
//! files are done. However many those are, they take no more room than there are gaps between them.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Range};

/// Of what someone else says, no more separate parts are noted. Who says something else each time
/// isn't worth more memory, and what isn't noted is only asked for or shown a little worse.
pub const NOTED: usize = 1 << 17;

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
        self.all.iter().map(|(from, to)| *from..*to)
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

    /// Those of these that aren't.
    pub fn missing(&self, r: Range<u64>) -> impl Iterator<Item = Range<u64>> + '_ {
        let mut at = r.start;
        std::iter::from_fn(move || {
            let from = self.next_missing(at);
            let to = self.next(from).map_or(r.end, |n| n.start.min(r.end));
            at = to;
            (from < to).then_some(from..to)
        })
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

    /// Someone else says so.
    pub fn note(&mut self, new: Range<u64>) {
        if self.parts() < NOTED || self.has(new.start.saturating_sub(1)) {
            self.insert(new);
        }
    }

    /// Someone else says that it isn't so any more. With too many parts none are left.
    pub fn unnote(&mut self, r: Range<u64>) {
        if self.parts() >= NOTED {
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
