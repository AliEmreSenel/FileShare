//! A map and a set with room for a few, in place of the standard library's: what's proven is what
//! our code does with one, not the map itself. Nothing is ever moved in it, which is much less to
//! prove than something in order.

use std::ops::RangeBounds;

const ROOM: usize = 3;

#[derive(Clone, Debug)]
pub struct BTreeMap<K, V>([Option<(K, V)>; ROOM]);

impl<K, V> Default for BTreeMap<K, V> {
    fn default() -> Self {
        Self([const { None }; ROOM])
    }
}

/// Those that are left to go through, the smallest first.
pub struct Left<T>([Option<T>; ROOM]);

impl<K: Ord, V> Left<(K, V)> {
    fn take(&mut self, first: bool) -> Option<(K, V)> {
        let mut at = 0;
        for n in 1..ROOM {
            let better = match (&self.0[at], &self.0[n]) {
                (None, _) => true,
                (_, None) => false,
                (Some((a, _)), Some((b, _))) => (b < a) == first,
            };
            at = if better { n } else { at };
        }
        for n in 0..ROOM {
            if n == at {
                return self.0[n].take();
            }
        }
        None
    }
}

impl<K: Ord, V> Iterator for Left<(K, V)> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        self.take(true)
    }
}

impl<K: Ord, V> DoubleEndedIterator for Left<(K, V)> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.take(false)
    }
}

impl<K: Ord, V> BTreeMap<K, V> {
    /// With these, no two for the same key.
    pub fn of(all: [Option<(K, V)>; ROOM]) -> Self {
        Self(all)
    }

    /// All of them, in no order.
    pub fn each(&self) -> &[Option<(K, V)>; ROOM] {
        &self.0
    }

    pub fn len(&self) -> usize {
        let mut n = 0;
        for one in &self.0 {
            n += usize::from(one.is_some());
        }
        n
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, k: &K) -> Option<&V> {
        let mut found = None;
        for one in &self.0 {
            match one {
                Some((its, v)) if its == k => found = Some(v),
                _ => {}
            }
        }
        found
    }

    pub fn contains_key(&self, k: &K) -> bool {
        self.get(k).is_some()
    }

    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        let mut found = None;
        for one in &mut self.0 {
            match one {
                Some((its, v)) if its == k => found = Some(v),
                _ => {}
            }
        }
        found
    }

    pub fn iter(&self) -> Left<(&K, &V)> {
        self.range(..)
    }

    pub fn range(&self, r: impl RangeBounds<K>) -> Left<(&K, &V)> {
        let one = |n: usize| {
            let (k, v) = self.0[n].as_ref()?;
            r.contains(k).then_some((k, v))
        };
        Left([one(0), one(1), one(2)])
    }

    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        let was = self.remove(&k);
        let mut new = Some((k, v));
        for one in &mut self.0 {
            if one.is_none() {
                *one = new.take();
            }
        }
        assert!(new.is_none(), "more than there is room for");
        was
    }

    pub fn remove(&mut self, k: &K) -> Option<V> {
        let mut was = None;
        for one in &mut self.0 {
            if one.as_ref().is_some_and(|(its, _)| its == k) {
                was = one.take();
            }
        }
        was.map(|(_, v)| v)
    }
}

impl<K: Ord, V> IntoIterator for BTreeMap<K, V> {
    type Item = (K, V);
    type IntoIter = Left<(K, V)>;
    fn into_iter(self) -> Self::IntoIter {
        Left(self.0)
    }
}

impl<'a, K: Ord, V> IntoIterator for &'a BTreeMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Left<(&'a K, &'a V)>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, K: Ord, V> IntoIterator for &'a mut BTreeMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = Left<(&'a K, &'a mut V)>;
    fn into_iter(self) -> Self::IntoIter {
        let one = |one: &'a mut Option<(K, V)>| one.as_mut().map(|(k, v)| (&*k, v));
        let [a, b, c] = &mut self.0;
        Left([one(a), one(b), one(c)])
    }
}

impl<K: Ord, V: PartialEq> PartialEq for BTreeMap<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}

impl<K: Ord, V: Eq> Eq for BTreeMap<K, V> {}

#[derive(Clone, Debug)]
pub struct BTreeSet<K>(BTreeMap<K, ()>);

impl<K> Default for BTreeSet<K> {
    fn default() -> Self {
        Self(BTreeMap::default())
    }
}

impl<K: Ord> BTreeSet<K> {
    pub fn of(all: [Option<K>; ROOM]) -> Self {
        Self(BTreeMap::of(all.map(|k| Some((k?, ())))))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn contains(&self, k: &K) -> bool {
        self.0.get(k).is_some()
    }

    pub fn insert(&mut self, k: K) -> bool {
        self.0.insert(k, ()).is_none()
    }

    pub fn remove(&mut self, k: &K) -> bool {
        self.0.remove(k).is_some()
    }

    pub fn range(&self, r: impl RangeBounds<K>) -> impl Iterator<Item = &K> + '_ {
        self.0.range(r).map(|(k, _)| k)
    }
}
