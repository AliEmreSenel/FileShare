//! Maps and sets with room for a few, in place of the standard library's: what's proven is what
//! our code does with one, not the map itself. Nothing is ever moved in it, which is much less to
//! prove than something in order.

use crate::wire::Region;
use std::{
    borrow::Borrow,
    cmp::Ordering,
    ops::{Deref, DerefMut, RangeBounds},
    ptr::NonNull,
};

const ROOM: usize = 3;

/// One of them, in memory of its own: a pointer to one of a few of these is much less to prove
/// something of than one into the middle of something large. It's never freed.
struct At<T> {
    at: NonNull<T>,
}

unsafe impl<T: Send> Send for At<T> {}
unsafe impl<T: Sync> Sync for At<T> {}

impl<T> At<T> {
    fn new(it: T) -> Self {
        let at = NonNull::from(Box::leak(Box::new(it)));
        Self { at }
    }

    fn take(self) -> T {
        unsafe { self.at.read() }
    }
}

impl<T> Deref for At<T> {
    type Target = T;
    fn deref(&self) -> &T {
        unsafe { self.at.as_ref() }
    }
}

impl<T> DerefMut for At<T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { self.at.as_mut() }
    }
}

impl<T: Clone> Clone for At<T> {
    fn clone(&self) -> Self {
        Self::new(T::clone(self))
    }
}

#[derive(Clone)]
pub struct BTreeMap<K, V>([Option<At<(K, V)>>; ROOM]);

impl<K, V> std::fmt::Debug for BTreeMap<K, V> {
    fn fmt(&self, _: &mut std::fmt::Formatter) -> std::fmt::Result {
        Ok(())
    }
}

impl<K, V> Default for BTreeMap<K, V> {
    fn default() -> Self {
        Self([const { None }; ROOM])
    }
}

/// Those that are left to go through, the smallest first.
#[derive(Clone)]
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
    pub fn new() -> Self {
        Self::default()
    }

    /// With these, no two for the same key.
    pub fn of([a, b, c]: [Option<(K, V)>; ROOM]) -> Self {
        Self([a.map(At::new), b.map(At::new), c.map(At::new)])
    }

    /// All of them, in no order.
    pub fn each(&self) -> [Option<&(K, V)>; ROOM] {
        let [a, b, c] = &self.0;
        [
            a.as_ref().map(|a| &**a),
            b.as_ref().map(|b| &**b),
            c.as_ref().map(|c| &**c),
        ]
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

    pub fn get<Q: ?Sized + Eq>(&self, k: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let mut found = None;
        for one in &self.0 {
            if let Some(one) = one {
                let (its, v) = &**one;
                found = if (*its).borrow() == k { Some(v) } else { found };
            }
        }
        found
    }

    pub fn contains_key<Q: ?Sized + Eq>(&self, k: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.get(k).is_some()
    }

    pub fn get_mut<Q: ?Sized + Eq>(&mut self, k: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
    {
        let mut found = None;
        for one in &mut self.0 {
            if let Some(one) = one {
                let (its, v) = &mut **one;
                found = if (*its).borrow() == k { Some(v) } else { found };
            }
        }
        found
    }

    /// In whatever order they're in here: that's more than there can be.
    pub fn iter(&self) -> Any<(&K, &V)> {
        let one = |n: usize| self.0[n].as_ref().map(|one| (&one.0, &one.1));
        Any([one(0), one(1), one(2)])
    }

    pub fn iter_mut(&mut self) -> Any<(&K, &mut V)> {
        self.into_iter()
    }

    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(k, _)| k)
    }

    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, v)| v)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.into_iter().map(|(_, v)| v)
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn drain(&mut self) -> Any<(K, V)> {
        std::mem::take(self).into_iter()
    }

    pub fn retain(&mut self, mut stays: impl FnMut(&K, &mut V) -> bool) {
        for one in &mut self.0 {
            let stays = one.as_mut().is_none_or(|one| {
                let (k, v) = &mut **one;
                stays(k, v)
            });
            if !stays {
                *one = None;
            }
        }
    }

    pub fn extract_if(
        &mut self,
        r: impl RangeBounds<K>,
        mut which: impl FnMut(&K, &mut V) -> bool,
    ) -> impl Iterator<Item = (K, V)> {
        self.retain(|k, v| !(r.contains(k) && which(k, v)));
        std::iter::empty()
    }

    pub fn entry(&mut self, k: K) -> Of<'_, K, V> {
        Of(self, k)
    }

    pub fn range(&self, r: impl RangeBounds<K>) -> Left<(&K, &V)> {
        in_order(&r);
        let one = |n: usize| {
            let (k, v) = &**self.0[n].as_ref()?;
            r.contains(k).then_some((k, v))
        };
        Left([one(0), one(1), one(2)])
    }

    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        let was = self.remove(&k);
        let mut new = Some(At::new((k, v)));
        for one in &mut self.0 {
            if one.is_none() {
                *one = new.take();
            }
        }
        assert!(new.is_none(), "more than there is room for");
        was
    }

    pub fn remove<Q: ?Sized + Eq>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let mut was = None;
        for one in &mut self.0 {
            if one.as_ref().is_some_and(|one| one.0.borrow() == k) {
                was = one.take();
            }
        }
        was.map(|one| one.take().1)
    }
}

/// The real ones panic if a range isn't.
fn in_order<K: Ord>(r: &impl RangeBounds<K>) {
    use std::ops::Bound::{Excluded, Included};
    if let (Included(a) | Excluded(a), Included(b) | Excluded(b)) = (r.start_bound(), r.end_bound())
    {
        assert!(a <= b, "a range that runs backwards");
    }
}

/// Where one is, or would be.
pub struct Of<'a, K, V>(&'a mut BTreeMap<K, V>, K);

impl<'a, K: Ord, V> Of<'a, K, V> {
    pub fn or_insert_with(self, new: impl FnOnce() -> V) -> &'a mut V {
        let Of(all, k) = self;
        let mut at = ROOM;
        for n in 0..ROOM {
            if all.0[n].as_ref().is_some_and(|one| one.0 == k) {
                at = n;
            }
        }
        if at == ROOM {
            for n in 0..ROOM {
                if all.0[n].is_none() {
                    at = n;
                }
            }
            assert!(at < ROOM, "more than there is room for");
            all.0[at] = Some(At::new((k, new())));
        }
        match &mut all.0[at] {
            Some(one) => &mut one.1,
            None => unreachable!(),
        }
    }

    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        self.or_insert_with(V::default)
    }
}

impl<K: Ord, V> Extend<(K, V)> for BTreeMap<K, V> {
    fn extend<T: IntoIterator<Item = (K, V)>>(&mut self, all: T) {
        for (k, v) in all {
            self.insert(k, v);
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for BTreeMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(all: T) -> Self {
        let mut it = Self::default();
        it.extend(all);
        it
    }
}

/// Nothing is saved here.
impl<K, V> serde::Serialize for BTreeMap<K, V> {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
        unreachable!()
    }
}

impl<'de, K, V> serde::Deserialize<'de> for BTreeMap<K, V> {
    fn deserialize<D: serde::Deserializer<'de>>(_: D) -> Result<Self, D::Error> {
        unreachable!()
    }
}

impl<K: Ord, V> IntoIterator for BTreeMap<K, V> {
    type Item = (K, V);
    type IntoIter = Any<(K, V)>;
    fn into_iter(self) -> Self::IntoIter {
        let [a, b, c] = self.0;
        Any([a.map(At::take), b.map(At::take), c.map(At::take)])
    }
}

impl<'a, K: Ord, V> IntoIterator for &'a BTreeMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Any<(&'a K, &'a V)>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, K: Ord, V> IntoIterator for &'a mut BTreeMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = Any<(&'a K, &'a mut V)>;
    fn into_iter(self) -> Self::IntoIter {
        let one = |one: &'a mut Option<At<(K, V)>>| {
            let (k, v) = &mut **one.as_mut()?;
            Some((&*k, v))
        };
        let [a, b, c] = &mut self.0;
        Any([one(a), one(b), one(c)])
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
    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn of(all: [Option<K>; ROOM]) -> Self {
        let [a, b, c] = all;
        let one = |k: Option<K>| Some((k?, ()));
        Self(BTreeMap::of([one(a), one(b), one(c)]))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn contains<Q: ?Sized + Eq>(&self, k: &Q) -> bool
    where
        K: Borrow<Q>,
    {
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

    pub fn iter(&self) -> impl Iterator<Item = &K> + '_ {
        self.0.keys()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn retain(&mut self, mut stays: impl FnMut(&K) -> bool) {
        self.0.retain(|k, _| stays(k));
    }
}

impl<K: Ord> FromIterator<K> for BTreeSet<K> {
    fn from_iter<T: IntoIterator<Item = K>>(all: T) -> Self {
        Self(all.into_iter().map(|k| (k, ())).collect())
    }
}

impl<'a, K: Ord> IntoIterator for &'a BTreeSet<K> {
    type Item = &'a K;
    type IntoIter = std::iter::Map<Any<(&'a K, &'a ())>, fn((&'a K, &'a ())) -> &'a K>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter().map(|(k, _)| k)
    }
}

impl<K: Ord> IntoIterator for BTreeSet<K> {
    type Item = K;
    type IntoIter = std::iter::Map<Any<(K, ())>, fn((K, ())) -> K>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter().map(|(k, _)| k)
    }
}

impl PartialOrd for Region {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Region {
    fn cmp(&self, other: &Self) -> Ordering {
        let all = |r: &Self| [r.files.start, r.files.end, r.bytes.start, r.bytes.end];
        all(self).cmp(&all(other))
    }
}

/// In no order.
#[derive(Clone, Debug)]
pub struct HashMap<K, V>(BTreeMap<K, V>);

impl<K, V> Default for HashMap<K, V> {
    fn default() -> Self {
        Self(BTreeMap::default())
    }
}

impl<K, V> std::ops::Deref for HashMap<K, V> {
    type Target = BTreeMap<K, V>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<K, V> std::ops::DerefMut for HashMap<K, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Those that are left to go through. Each time all are looked at: where it was the last time would be
/// one more thing to prove for each of them.
#[derive(Clone)]
pub struct Any<T>([Option<T>; ROOM]);

impl<T> Iterator for Any<T> {
    type Item = T;
    fn next(&mut self) -> Option<T> {
        let mut next = None;
        for one in &mut self.0 {
            if next.is_none() {
                next = one.take();
            }
        }
        next
    }
}

impl<K: Ord, V> HashMap<K, V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn of(all: [Option<(K, V)>; ROOM]) -> Self {
        Self(BTreeMap::of(all))
    }
}

impl<K: Ord, V> IntoIterator for HashMap<K, V> {
    type Item = (K, V);
    type IntoIter = Any<(K, V)>;
    fn into_iter(self) -> Self::IntoIter {
        let [a, b, c] = self.0 .0;
        Any([a.map(At::take), b.map(At::take), c.map(At::take)])
    }
}

impl<'a, K: Ord, V> IntoIterator for &'a HashMap<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = Any<(&'a K, &'a V)>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<'a, K: Ord, V> IntoIterator for &'a mut HashMap<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = Any<(&'a K, &'a mut V)>;
    fn into_iter(self) -> Self::IntoIter {
        let one = |one: &'a mut Option<At<(K, V)>>| {
            let (k, v) = &mut **one.as_mut()?;
            Some((&*k, v))
        };
        let [a, b, c] = &mut self.0 .0;
        Any([one(a), one(b), one(c)])
    }
}

pub type HashSet<K> = BTreeSet<K>;

/// In place of tokio's, which wakes up others: whether it's still there may be either way.
pub mod watch {
    use std::marker::PhantomData;

    #[derive(Default)]
    pub struct Sender<T>(PhantomData<T>);

    #[derive(Clone)]
    pub struct Receiver<T>(PhantomData<T>);

    impl<T> Sender<T> {
        pub fn subscribe(&self) -> Receiver<T> {
            Receiver(PhantomData)
        }
    }

    impl<T> Receiver<T> {
        pub fn has_changed(&self) -> Result<bool, ()> {
            match kani::any() {
                true => Ok(false),
                false => Err(()),
            }
        }

        pub async fn changed(&mut self) -> Result<(), ()> {
            Err(())
        }
    }
}

/// In place of the standard library's: which one it is, and nothing that has to be freed.
pub struct Arc<T>(u32, std::marker::PhantomData<T>);

static mut NEXT: u32 = 0;

impl<T> Arc<T> {
    pub fn new(_: T) -> Self {
        Self::default()
    }

    pub fn ptr_eq(a: &Self, b: &Self) -> bool {
        a.0 == b.0
    }

    /// Any there can be by now.
    pub fn any() -> Self {
        Self(kani::any(), std::marker::PhantomData)
    }

    pub fn as_ptr(_: &Self) -> *const T {
        std::ptr::null()
    }
}

impl<T> Clone for Arc<T> {
    fn clone(&self) -> Self {
        Self(self.0, self.1)
    }
}

/// Another one.
impl<T> Default for Arc<T> {
    fn default() -> Self {
        unsafe {
            NEXT += 1;
            Self(NEXT, std::marker::PhantomData)
        }
    }
}

impl<T> std::fmt::Debug for Arc<T> {
    fn fmt(&self, _: &mut std::fmt::Formatter) -> std::fmt::Result {
        Ok(())
    }
}

/// Nothing is known of what's in it: [`Default`] gives anything, and something else each time.
impl<T: Default> std::ops::Deref for Arc<T> {
    type Target = T;
    fn deref(&self) -> &T {
        Box::leak(Box::default())
    }
}

/// A few, one after the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vec<T>([Option<T>; ROOM]);

impl<T> Default for Vec<T> {
    fn default() -> Self {
        Self([const { None }; ROOM])
    }
}

impl<T> Vec<T> {
    pub fn one(one: Option<T>) -> Self {
        Self([one, None, None])
    }

    pub fn each(&self) -> &[Option<T>; ROOM] {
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
        self.0[0].is_none()
    }

    pub fn push(&mut self, new: T) {
        let mut new = Some(new);
        for one in &mut self.0 {
            if one.is_none() {
                *one = new.take();
            }
        }
        assert!(new.is_none(), "more than there is room for");
    }

    pub fn first(&self) -> Option<&T> {
        self.0[0].as_ref()
    }

    pub fn last_mut(&mut self) -> Option<&mut T> {
        let [a, b, c] = &mut self.0;
        c.as_mut().or(b.as_mut()).or(a.as_mut())
    }

    pub fn iter(&self) -> Any<&T> {
        let [a, b, c] = &self.0;
        Any([a.as_ref(), b.as_ref(), c.as_ref()])
    }

    /// The first ones, and only those.
    pub fn drain(&mut self, r: std::ops::RangeTo<usize>) -> Any<T> {
        let mut out = [const { None }; ROOM];
        let mut left = Self::default();
        for (n, one) in std::mem::take(self).0.into_iter().enumerate() {
            match one {
                Some(one) if n < r.end => out[n] = Some(one),
                Some(one) => left.push(one),
                None => {}
            }
        }
        *self = left;
        Any(out)
    }
}

impl<T> IntoIterator for Vec<T> {
    type Item = T;
    type IntoIter = Any<T>;
    fn into_iter(self) -> Any<T> {
        Any(self.0)
    }
}

impl<T> FromIterator<T> for Vec<T> {
    fn from_iter<I: IntoIterator<Item = T>>(all: I) -> Self {
        let mut it = Self::default();
        it.extend(all);
        it
    }
}

impl<T> Extend<T> for Vec<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, all: I) {
        all.into_iter().for_each(|one| self.push(one));
    }
}
