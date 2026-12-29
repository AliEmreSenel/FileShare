//! Which relays there are connections to, and how long each is kept: the part
//! of [`crate::pool`] that decides, without a network.

#[cfg(kani)]
use few::Vec;
use fileshare_core::{Error, Result};
use std::{
    fmt::Display,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// Connections kept for addresses of others that nobody uses at the moment;
/// the least recently used is dropped.
const MAX_IDLE: usize = if cfg!(kani) { 1 } else { 16 };
/// But not before that: someone may still be about to use it.
const NEW: Duration = Duration::from_secs(60);
pub(crate) const IDLE: Duration = Duration::from_secs(600);

/// A connection to a relay, as far as it matters here.
pub(crate) trait Conn: Clone {
    type Key: Copy + PartialEq + Display;
    /// Which relay answered last, once one has.
    fn key(&self) -> Option<Self::Key>;
    /// Whether it's still there.
    fn is_up(&self) -> bool;
    /// Whether something goes through it.
    fn is_busy(&self) -> bool;
    /// Whether it's the same connection.
    fn is(&self, other: &Self) -> bool;
    fn end(&self);
}

pub(crate) struct Entry<C: Conn> {
    /// `relay+ws(s)|quic://host[:port]`
    pub host: String,
    pub conn: C,
    /// Take no other relay there than this one.
    pub pinned: Option<C::Key>,
    /// Which relay each asked for who wants to stay connected, and what for: one
    /// that was found may also be a server in the settings. With nobody it's
    /// kept while it's used.
    homes: Vec<(Option<C::Key>, Use)>,
    /// Whether links that others open are taken. Whoever waits for them looks
    /// here, once someone does.
    pub accepting: Arc<AtomicBool>,
    listens: bool,
    last_used: Instant,
}

impl<C: Conn> Entry<C> {
    pub fn is_home(&self) -> bool {
        !self.homes.is_empty()
    }

    /// Whether it's there for others to reach us.
    pub fn is_for_others(&self) -> bool {
        self.homes.iter().any(|(_, what)| *what == Use::Home)
    }

    /// A relay hands links to our latest connection, whatever that's for. Only
    /// those are turned down that come through a server for finding devices.
    fn accepts(&self) -> bool {
        !self.is_home() || self.is_for_others()
    }
}

/// What a relay is wanted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Use {
    /// To be reached through it, for as long as nobody says otherwise.
    Home,
    /// To stay connected, but not to be reached through it.
    Quiet,
    /// To reach someone who is there.
    Dial,
}

pub(crate) struct Book<C: Conn>(Vec<Entry<C>>);

impl<C: Conn> Default for Book<C> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<C: Conn> Book<C> {
    pub fn all(&self) -> &Vec<Entry<C>> {
        &self.0
    }

    /// The entry for the relay `wanted` at `host`, or for the one that's there.
    /// An error if another one is, as far as that's known now.
    fn position(&self, host: &str, wanted: Option<C::Key>) -> Result<Option<usize>> {
        let mut best: Option<(u8, usize)> = None;
        let mut another = None;
        for (i, e) in self.0.iter().enumerate().filter(|(_, e)| e.host == host) {
            let there = e.conn.key();
            let fits = match (wanted, e.pinned.or(there)) {
                (Some(wanted), Some(known)) if wanted == known => 2,
                (Some(_), None) => 0,
                (Some(_), Some(_)) => {
                    another = another.or(there.filter(|_| e.conn.is_up()));
                    continue;
                }
                // One that doesn't let us in may be waiting for a relay that's
                // gone.
                (None, _) if e.pinned.is_none() || e.conn.is_up() => 2,
                (None, _) => continue,
            };
            let fits = fits + u8::from(e.is_home());
            if best.is_none_or(|(most, _)| fits > most) {
                best = Some((fits, i));
            }
        }
        match (best, wanted, another) {
            (None, Some(wanted), Some(there)) => {
                let host = host.split_once("://").map_or(host, |(_, h)| h);
                Err(Error::Auth(format!(
                    "relay at {host} is {there}, not {wanted}"
                )))
            }
            _ => Ok(best.map(|(_, i)| i)),
        }
    }

    /// The connection to the relay at `host`, opened if there's none. If
    /// somebody has to wait for links that come through it from now on, also
    /// where it says whether they're to be taken.
    pub fn take(
        &mut self,
        host: &str,
        wanted: Option<C::Key>,
        what: Use,
        now: Instant,
        open: impl FnOnce() -> Result<C>,
    ) -> Result<(C, Option<Arc<AtomicBool>>)> {
        let at = match self.position(host, wanted)? {
            Some(at) => at,
            None => {
                let conn = open()?;
                if what == Use::Dial {
                    self.make_room(now);
                }
                self.0.push(Entry {
                    host: host.to_string(),
                    conn,
                    pinned: wanted,
                    homes: Vec::new(),
                    accepting: Arc::default(),
                    listens: false,
                    last_used: now,
                });
                self.0.len() - 1
            }
        };
        let e = &mut self.0[at];
        e.last_used = now;
        if what != Use::Dial {
            e.homes.push((wanted, what));
        }
        let accepts = e.accepts();
        e.accepting.store(accepts, Ordering::Relaxed);
        let start = accepts && !e.listens;
        e.listens |= start;
        Ok((e.conn.clone(), start.then(|| e.accepting.clone())))
    }

    /// One of those who wanted to be reached through it no longer does, and says
    /// what it asked for. Whether that was the last who wanted to stay connected.
    /// What goes through the relay isn't cut off.
    pub fn leave(&mut self, host: &str, wanted: Option<C::Key>, now: Instant) -> bool {
        let left = self.0.iter().enumerate().find_map(|(at, e)| {
            let which = e.homes.iter().position(|h| *h == (wanted, Use::Home))?;
            (e.host == host).then_some((at, which))
        });
        let Some((at, which)) = left else {
            return false;
        };
        let e = &mut self.0[at];
        e.homes.swap_remove(which);
        e.accepting.store(e.accepts(), Ordering::Relaxed);
        if e.is_home() {
            return false;
        }
        e.last_used = now;
        if !e.conn.is_busy() {
            self.0.remove(at).conn.end();
        }
        true
    }

    /// It got through.
    pub fn used(&mut self, conn: &C, now: Instant) {
        for e in self.0.iter_mut().filter(|e| e.conn.is(conn)) {
            e.last_used = now;
        }
    }

    /// End what nobody has used for a while. Whether there's more to come.
    pub fn sweep(&mut self, now: Instant) -> bool {
        self.0.retain_mut(|e| {
            if e.conn.is_busy() {
                e.last_used = now;
            }
            let keep = e.is_home() || now.duration_since(e.last_used) < IDLE;
            if !keep {
                e.conn.end();
            }
            keep
        });
        self.0.iter().any(|e| !e.is_home())
    }

    fn make_room(&mut self, now: Instant) {
        self.sweep(now);
        let idle = |e: &Entry<C>| {
            !e.is_home() && !e.conn.is_busy() && now.duration_since(e.last_used) >= NEW
        };
        while self.0.iter().filter(|e| idle(e)).count() >= MAX_IDLE {
            let all = self.0.iter().enumerate().filter(|(_, e)| idle(e));
            let Some((oldest, _)) = all.min_by_key(|(_, e)| e.last_used) else {
                return;
            };
            self.0.remove(oldest).conn.end();
        }
    }
}

/// In place of the standard library's: room for three, which stay where they are in memory and
/// are never freed, as that's much less to prove.
#[cfg(kani)]
mod few {
    use std::{
        iter::FilterMap,
        ops::{Index, IndexMut},
        ptr::NonNull,
    };

    pub struct Vec<T>([Option<NonNull<T>>; 3]);
    type Iter<'a, T> = FilterMap<
        std::slice::Iter<'a, Option<NonNull<T>>>,
        fn(&Option<NonNull<T>>) -> Option<&'a T>,
    >;

    unsafe impl<T: Send> Send for Vec<T> {}

    fn get<'a, T>(one: Option<NonNull<T>>) -> &'a mut T {
        unsafe { one.expect("there is none").as_mut() }
    }

    impl<T> Vec<T> {
        pub fn new() -> Self {
            Self([None; 3])
        }

        pub fn len(&self) -> usize {
            self.iter().count()
        }

        pub fn is_empty(&self) -> bool {
            self.0[0].is_none()
        }

        pub fn push(&mut self, new: T) {
            let free = self.0.iter_mut().find(|one| one.is_none());
            *free.expect("more than there is room for") = Some(Box::leak(Box::new(new)).into());
        }

        pub fn iter(&self) -> Iter<'_, T> {
            self.0
                .iter()
                .filter_map(|one| one.map(|one| unsafe { one.as_ref() }))
        }

        pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
            self.0.into_iter().flatten().map(|one| get(Some(one)))
        }

        /// Those after it move up.
        pub fn remove(&mut self, at: usize) -> &mut T {
            let was = self.0[at].take();
            for n in at..2 {
                self.0.swap(n, n + 1);
            }
            get(was)
        }

        /// The last one takes its place.
        pub fn swap_remove(&mut self, at: usize) -> &mut T {
            let last = self.len() - 1;
            self.0.swap(at, last);
            get(self.0[last].take())
        }

        pub fn retain_mut(&mut self, mut stays: impl FnMut(&mut T) -> bool) {
            let [a, b, c] = self.0.map(|one| one.filter(|_| stays(get(one))));
            self.0 = match (a, b) {
                (None, None) => [c, None, None],
                (None, _) => [b, c, None],
                (_, None) => [a, c, None],
                _ => [a, b, c],
            };
        }
    }

    impl<T> Index<usize> for Vec<T> {
        type Output = T;
        fn index(&self, at: usize) -> &T {
            get(self.0[at])
        }
    }

    impl<T> IndexMut<usize> for Vec<T> {
        fn index_mut(&mut self, at: usize) -> &mut T {
            get(self.0[at])
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Which connections were ended.
    static mut ENDED: [bool; 3] = [false; 3];

    fn ended(id: usize) -> bool {
        unsafe { ENDED[id] }
    }

    #[derive(Clone, Copy)]
    struct Fake {
        id: usize,
        key: Option<u8>,
        up: bool,
        busy: bool,
    }

    impl Conn for Fake {
        type Key = u8;
        fn key(&self) -> Option<u8> {
            self.key
        }
        fn is_up(&self) -> bool {
            self.up
        }
        fn is_busy(&self) -> bool {
            self.busy
        }
        fn is(&self, other: &Self) -> bool {
            self.id == other.id
        }
        fn end(&self) {
            unsafe { ENDED[self.id] = true };
        }
    }

    fn text(_: std::fmt::Arguments<'_>) -> String {
        String::new()
    }

    fn at(secs: u32) -> Instant {
        unsafe { std::mem::transmute([u64::from(secs), 0]) }
    }

    fn any_relay() -> Option<u8> {
        kani::any()
    }

    fn any_host() -> &'static str {
        if kani::any() {
            "a"
        } else {
            "b"
        }
    }

    /// It takes links exactly if it's to, and someone waits for them then. Whoever asked for a
    /// relay got none that's known to be another.
    fn is_sound(e: &Entry<Fake>, now: Instant) -> bool {
        let takes = e.accepting.load(Ordering::Relaxed);
        let its = |w: &Option<u8>| w.is_none() || e.pinned.is_none() || *w == e.pinned;
        let known = e.conn.key.is_none() || e.pinned.is_none() || e.conn.key == e.pinned;
        let homes = e.homes.iter().all(|(w, what)| *what != Use::Dial && its(w));
        takes == e.accepts() && (!takes || e.listens) && homes && known && e.last_used <= now
    }

    fn any_entry(id: usize, homes: usize, now: Instant) -> Entry<Fake> {
        let want = || {
            let what = if kani::any() { Use::Home } else { Use::Quiet };
            (any_relay(), what)
        };
        let mut all = Vec::new();
        for _ in 0..kani::any_where(|n| *n <= homes) {
            all.push(want());
        }
        let e = Entry {
            host: any_host().into(),
            conn: Fake {
                id,
                key: any_relay(),
                up: kani::any(),
                busy: kani::any(),
            },
            pinned: any_relay(),
            homes: all,
            accepting: Arc::new(AtomicBool::new(kani::any())),
            listens: kani::any(),
            last_used: at(kani::any()),
        };
        kani::assume(is_sound(&e, now));
        e
    }

    /// With two, one of which has up to that many who want to keep it.
    fn any(homes: usize, now: Instant) -> Book<Fake> {
        let mut all = Vec::new();
        all.push(any_entry(0, homes, now));
        all.push(any_entry(1, 1, now));
        Book(all)
    }

    /// What was known of one.
    #[derive(Clone, Copy)]
    struct Was {
        homes: usize,
        busy: bool,
        up: bool,
        used: Instant,
        /// At the address that's asked for.
        here: bool,
        /// Which relay it is, as far as that's known.
        is: Option<u8>,
        listens: bool,
    }

    fn was(e: &Entry<Fake>, host: &str) -> Was {
        Was {
            homes: e.homes.len(),
            busy: e.conn.busy,
            up: e.conn.up,
            used: e.last_used,
            here: e.host == host,
            is: e.pinned.or(e.conn.key),
            listens: e.listens,
        }
    }

    fn find(book: &Book<Fake>, id: usize) -> Option<&Entry<Fake>> {
        book.0.iter().find(|e| e.conn.id == id)
    }

    /// Whoever asks for a relay gets that one, or one of which nobody knows yet which it is. What's
    /// kept, used, or was just taken isn't ended for it.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(std::fmt::format, text)]
    fn a_relay_is_the_one_asked_for() {
        let now = at(kani::any());
        let mut book = any(1, now);
        let (host, wanted) = (any_host(), any_relay());
        let was = [was(&book.0[0], host), was(&book.0[1], host)];
        let another = |n: usize| {
            was[n].here && wanted.is_some() && was[n].is.is_some_and(|k| wanted != Some(k))
        };
        let what = [Use::Home, Use::Quiet, Use::Dial][kani::any_where(|n: &usize| *n < 3)];
        let new = Fake {
            id: 2,
            key: None,
            up: false,
            busy: false,
        };
        let opens = kani::any::<bool>();
        let got = book.take(host, wanted, what, now, || {
            opens.then_some(new).ok_or(Error::Closed)
        });
        let got = got.map(|(conn, start)| (conn.id, start.is_some())).ok();
        for n in 0..2 {
            let e = find(&book, n);
            assert!(e.is_none() == ended(n));
            let mine = got.is_some_and(|(id, _)| id == n);
            match e {
                Some(e) => {
                    let more = usize::from(mine && what != Use::Dial);
                    assert!(e.homes.len() == was[n].homes + more && is_sound(e, now));
                }
                None => {
                    let old = now.duration_since(was[n].used) >= NEW;
                    assert!(was[n].homes == 0 && !was[n].busy && old);
                    assert!(got.is_some_and(|(id, _)| id == 2) && what == Use::Dial);
                    kani::cover!(true, "another one had to go");
                }
            }
        }
        let Some((id, start)) = got else {
            let there = |n: usize| another(n) && was[n].up;
            assert!(!opens || there(0) || there(1));
            return kani::cover!(opens, "another relay is there");
        };
        let e = find(&book, id).unwrap();
        assert!(e.host == host && e.last_used == now && is_sound(e, now) && !ended(id));
        assert!(what == Use::Dial || e.homes.iter().last() == Some(&(wanted, what)));
        assert!(start == (e.listens && (id == 2 || !was[id].listens)));
        if id == 2 {
            assert!(e.pinned == wanted);
        } else {
            assert!(!another(id));
            // One that's known to be the right one comes first.
            let right = |n: usize| was[n].here && wanted.is_some() && was[n].is == wanted;
            assert!(right(id) || !right(1 - id));
            kani::cover!(right(id) && was[1 - id].here, "the right one of two");
        }
    }

    /// If one of those who wanted a relay no longer does, it's kept for all others, and nothing
    /// that goes through it is cut off.
    #[kani::proof]
    #[kani::unwind(4)]
    fn a_relay_stays_for_the_others() {
        let now = at(kani::any());
        let mut book = any(2, now);
        let (host, wanted) = (any_host(), any_relay());
        let was = [was(&book.0[0], host), was(&book.0[1], host)];
        let count = |e: &Entry<Fake>| {
            let its = |h: &&(Option<u8>, Use)| **h == (wanted, Use::Home);
            e.homes.iter().filter(its).count()
        };
        let counts = [count(&book.0[0]), count(&book.0[1])];
        let gone = book.leave(host, wanted, now);
        let mut left = 0;
        for n in 0..2 {
            let e = find(&book, n);
            assert!(e.is_none() == ended(n));
            let (homes, its) = e.map_or((0, 0), |e| (e.homes.len(), count(e)));
            let less = was[n].homes - homes;
            // Only what was asked for by whoever leaves.
            assert!(less <= 1 && counts[n] - its == less && (less == 0 || was[n].here));
            left += less;
            assert!(e.is_none_or(|e| is_sound(e, now)));
            if e.is_none() {
                assert!(less == 1 && !was[n].busy && gone);
                kani::cover!(true, "nobody wants it any more");
            }
            // Someone looks after it from now on.
            assert!(less == 0 || gone == (homes == 0));
            kani::cover!(less == 1 && homes == 1, "someone else still does");
            kani::cover!(less == 1 && homes == 0 && e.is_some(), "it's still used");
        }
        let any = |n: usize| was[n].here && counts[n] > 0;
        assert!(left == usize::from(any(0) || any(1)) && (left == 1 || !gone));
    }

    /// What nobody has used for a while ends, and nothing else does. For what's left, that time
    /// comes as well: it only begins again if it's used, and there's more to look after until then.
    #[kani::proof]
    #[kani::unwind(4)]
    fn what_nobody_uses_ends() {
        let now = at(kani::any());
        let mut book = any(1, now);
        let was = [was(&book.0[0], "a"), was(&book.0[1], "a")];
        let more = book.sweep(now);
        let mut left = false;
        for n in 0..2 {
            let e = find(&book, n);
            let unused = !was[n].busy && now.duration_since(was[n].used) >= IDLE;
            assert!(e.is_none() == ended(n) && ended(n) == (was[n].homes == 0 && unused));
            if let Some(e) = e {
                assert!(e.last_used == if was[n].busy { now } else { was[n].used });
                assert!(e.homes.len() == was[n].homes && is_sound(e, now));
                left |= was[n].homes == 0;
            }
        }
        assert!(more == left);
        kani::cover!(more && ended(0) && !ended(1), "one ends, one stays");
        kani::cover!(!more && ended(0) && ended(1), "both end");
    }
}
