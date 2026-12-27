//! Which relays there are connections to, and how long each is kept: the part
//! of [`crate::pool`] that decides, without a network.

use fileshare_core::{id::PeerId, Error, Result};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

/// Connections kept for addresses of others that nobody uses at the moment;
/// the least recently used is dropped.
const MAX_IDLE: usize = 16;
pub(crate) const IDLE: Duration = Duration::from_secs(600);

/// A connection to a relay, as far as it matters here.
pub(crate) trait Conn: Clone {
    /// Which relay answered last, once one has.
    fn key(&self) -> Option<PeerId>;
    /// Whether it's still there.
    fn is_up(&self) -> bool;
    /// Whether something goes through it.
    fn is_busy(&self) -> bool;
    /// Whether it's the same connection.
    fn is(&self, other: &Self) -> bool;
    fn end(&self);
}

#[derive(Clone)]
pub(crate) struct Entry<C> {
    /// `relay+ws(s)|quic://host[:port]`
    pub host: String,
    pub conn: C,
    /// Take no other relay there than this one.
    pub pinned: Option<PeerId>,
    /// Which relay each asked for who wants to stay connected, and what for: one
    /// that was found may also be a server in the settings. With nobody it's
    /// kept while it's used.
    homes: Vec<(Option<PeerId>, Use)>,
    /// Whether links that others open are taken. Whoever waits for them looks
    /// here, once someone does.
    pub accepting: Arc<AtomicBool>,
    listens: bool,
    last_used: Instant,
}

impl<C> Entry<C> {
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

pub(crate) struct Book<C>(Vec<Entry<C>>);

impl<C> Default for Book<C> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<C: Conn> Book<C> {
    pub fn all(&self) -> &[Entry<C>] {
        &self.0
    }

    /// The entry for the relay `wanted` at `host`, or for the one that's there.
    /// An error if another one is, as far as that's known now.
    fn position(&self, host: &str, wanted: Option<PeerId>) -> Result<Option<usize>> {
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
        wanted: Option<PeerId>,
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
    pub fn leave(&mut self, host: &str, wanted: Option<PeerId>, now: Instant) -> bool {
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
        let idle = |e: &Entry<C>| !e.is_home() && !e.conn.is_busy();
        while self.0.iter().filter(|e| idle(e)).count() >= MAX_IDLE {
            let all = self.0.iter().enumerate().filter(|(_, e)| idle(e));
            let Some((oldest, _)) = all.min_by_key(|(_, e)| e.last_used) else {
                return;
            };
            self.0.remove(oldest).conn.end();
        }
    }
}

/// Every order of what can happen at one address, with connections that are
/// only pretended: relays that come, go and are set up anew, people who want
/// to stay connected, dial or no longer care, traffic, and time.
#[cfg(test)]
mod ideal {
    use super::*;
    use std::{
        cell::RefCell,
        collections::{HashSet, VecDeque},
        rc::Rc,
    };

    const HOST: &str = "relay+ws://relay.example";
    const KEYS: [PeerId; 2] = [PeerId([1; 32]), PeerId([2; 32])];

    #[derive(Default)]
    struct State {
        pinned: Option<PeerId>,
        key: Option<PeerId>,
        up: bool,
        busy: bool,
        ended: bool,
        /// Since when nothing went through it, and nobody wanted it.
        idle_since: Option<Instant>,
        /// Someone waits for links that come through it, and looks here whether
        /// they're wanted.
        accepting: Option<Arc<AtomicBool>>,
    }

    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<State>>);

    impl Conn for Fake {
        fn key(&self) -> Option<PeerId> {
            self.0.borrow().key
        }
        fn is_up(&self) -> bool {
            self.0.borrow().up
        }
        fn is_busy(&self) -> bool {
            self.0.borrow().busy
        }
        fn is(&self, other: &Self) -> bool {
            Rc::ptr_eq(&self.0, &other.0)
        }
        fn end(&self) {
            assert!(!self.is_busy(), "what goes through it is cut off");
            assert!(!std::mem::replace(&mut self.0.borrow_mut().ended, true));
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Do {
        Take(Use, Option<usize>),
        Leave(Option<usize>),
        /// The relay lets a connection in that may be for it.
        Answer(usize),
        /// Something goes through a connection, or no longer does.
        Traffic(usize),
        /// The relay is set up anew, with another key.
        Anew,
        Wait,
        Sweep,
    }

    struct World {
        book: Book<Fake>,
        all: Vec<Fake>,
        /// Who wants to stay connected, and to which relay.
        held: Vec<(Fake, Option<PeerId>, Use)>,
        relay: usize,
        now: Instant,
    }

    impl World {
        fn new() -> Self {
            Self {
                book: Book::default(),
                all: Vec::new(),
                held: Vec::new(),
                relay: 0,
                now: Instant::now(),
            }
        }

        fn is_held(&self, conn: &Fake) -> bool {
            self.held.iter().any(|(c, ..)| c.is(conn))
        }

        /// Whether it could be done.
        fn step(&mut self, what: Do) -> bool {
            let now = self.now;
            match what {
                Do::Take(..) if self.all.len() >= 3 => return false,
                Do::Take(what, wanted) => {
                    if what != Use::Dial && self.held.len() >= 2 {
                        return false;
                    }
                    let wanted = wanted.map(|k| KEYS[k]);
                    let mut opened = None;
                    let taken = self.book.take(HOST, wanted, what, now, || {
                        let new = Fake::default();
                        new.0.borrow_mut().pinned = wanted;
                        new.0.borrow_mut().idle_since = Some(now);
                        opened = Some(new.clone());
                        Ok(new)
                    });
                    self.all.extend(opened);
                    let Ok((conn, accept)) = taken else {
                        // Only as another relay is there.
                        assert!(wanted.is_some_and(|w| w != KEYS[self.relay]));
                        return true;
                    };
                    let state = &mut *conn.0.borrow_mut();
                    assert!(!state.ended);
                    let is = state.pinned.or(state.key);
                    let right = wanted.is_none_or(|w| is.is_none_or(|k| k == w));
                    assert!(right, "it's connected to another relay than it asked for");
                    let there = state.pinned.is_none_or(|p| p == KEYS[self.relay]);
                    assert!(wanted.is_some() || there, "it waits for one that's gone");
                    let twice = accept.is_some() && state.accepting.is_some();
                    assert!(!twice, "its links are taken twice");
                    state.accepting = accept.or(state.accepting.take());
                    if what != Use::Dial {
                        state.idle_since = None;
                    }
                    if what != Use::Dial {
                        self.held.push((conn.clone(), wanted, what));
                    }
                }
                Do::Leave(wanted) => {
                    let wanted = wanted.map(|k| KEYS[k]);
                    // They say what they said when they came.
                    let same = |h: &(Fake, Option<PeerId>, Use)| (h.1, h.2) == (wanted, Use::Home);
                    let Some(at) = self.held.iter().position(same) else {
                        return false;
                    };
                    let before = self.book.all().len();
                    let gone = self.book.leave(HOST, wanted, now);
                    // Which of two that said the same doesn't matter.
                    let ours = |e: &Entry<Fake>, c: &Fake| e.conn.is(c);
                    let homes = |c: &Fake| {
                        let entry = self.book.all().iter().find(|e| ours(e, c));
                        entry.map_or(0, |e| e.homes.len())
                    };
                    let held = |c: &Fake| self.held.iter().filter(|(h, ..)| h.is(c)).count();
                    let at = (0..self.held.len())
                        .filter(|i| same(&self.held[*i]))
                        .find(|i| homes(&self.held[*i].0) < held(&self.held[*i].0))
                        .unwrap_or(at);
                    let (conn, ..) = self.held.remove(at);
                    assert_eq!(gone, !self.is_held(&conn));
                    if gone && !conn.0.borrow().ended {
                        assert_eq!(before, self.book.all().len());
                        assert!(conn.is_busy(), "it's kept for nothing");
                    }
                }
                Do::Answer(i) => {
                    let Some(conn) = self.all.get(i) else {
                        return false;
                    };
                    let mut state = conn.0.borrow_mut();
                    let there = KEYS[self.relay];
                    if state.up || state.pinned.is_some_and(|p| p != there) {
                        return false;
                    }
                    (state.key, state.up) = (Some(there), true);
                }
                Do::Traffic(i) => {
                    let Some(conn) = self.all.get(i) else {
                        return false;
                    };
                    if !conn.is_up() {
                        return false;
                    }
                    let busy = !conn.is_busy();
                    conn.0.borrow_mut().busy = busy;
                    let idle = !busy && !self.is_held(conn);
                    conn.0.borrow_mut().idle_since = idle.then_some(now);
                    if busy {
                        self.book.used(conn, now);
                    }
                }
                Do::Anew => {
                    if self.relay == 1 {
                        return false;
                    }
                    self.relay = 1;
                    for conn in &self.all {
                        conn.0.borrow_mut().up = false;
                        let was = std::mem::take(&mut conn.0.borrow_mut().busy);
                        if was && !self.is_held(conn) {
                            conn.0.borrow_mut().idle_since = Some(now);
                        }
                    }
                }
                Do::Wait => self.now += IDLE / 2,
                Do::Sweep => {
                    let more = self.book.sweep(now);
                    for conn in &self.all {
                        let state = conn.0.borrow();
                        let long = state.idle_since.is_some_and(|t| now - t >= IDLE * 2);
                        let kept = !state.ended && !self.is_held(conn);
                        assert!(!(kept && long), "it's kept though nobody uses it");
                        assert!(!kept || more, "nobody will look after it");
                    }
                }
            }
            true
        }

        fn check(&mut self) {
            for (conn, ..) in &self.held {
                assert!(!conn.0.borrow().ended, "someone still wants it");
                let entry = self.book.all().iter().find(|e| e.conn.is(conn));
                assert!(entry.expect("forgotten").is_home());
            }
            for e in self.book.all() {
                assert!(!e.conn.0.borrow().ended);
                assert_eq!(e.is_home(), self.is_held(&e.conn));
                // A relay hands what comes for us to any of them. Nobody wants it
                // from one that all who hold it only have for finding devices.
                let accepting = &e.conn.0.borrow().accepting;
                let takes = accepting
                    .as_ref()
                    .is_some_and(|a| a.load(Ordering::Relaxed));
                let all = self.held.iter().filter(|(c, ..)| e.conn.is(c));
                let (home, quiet): (Vec<_>, Vec<_>) = all.partition(|h| h.2 == Use::Home);
                assert_eq!(takes, quiet.is_empty() || !home.is_empty());
            }
            self.all.retain(|c| !c.0.borrow().ended);
            assert_eq!(self.all.len(), self.book.all().len(), "one is forgotten");
        }

        fn looks(&self) -> String {
            let age = |t: Instant| ((self.now - t).as_secs() / (IDLE.as_secs() / 2)).min(5);
            let one = |c: &Fake| {
                let s = c.0.borrow();
                let e = self.book.all().iter().find(|e| e.conn.is(c)).unwrap();
                let held: Vec<_> = self.held.iter().filter(|h| h.0.is(c)).collect();
                let held: Vec<_> = held.iter().map(|h| (h.1.map(|k| k.0[0]), h.2)).collect();
                let key = |k: Option<PeerId>| k.map(|k| k.0[0]);
                let idle = s.idle_since.map(age);
                let how = (s.up, s.busy, s.accepting.is_some());
                let known = (key(s.pinned), key(s.key), how, idle);
                format!("{known:?} {held:?} {} {}", e.homes.len(), age(e.last_used))
            };
            let all: Vec<_> = self.all.iter().map(one).collect();
            format!("{} {all:?}", self.relay)
        }
    }

    #[test]
    fn nothing_wanted_is_cut_off_and_nothing_else_is_kept() {
        let keys = [None, Some(0), Some(1)];
        let mut what = vec![Do::Anew, Do::Wait, Do::Sweep];
        what.extend((0..3).flat_map(|i| [Do::Answer(i), Do::Traffic(i)]));
        for key in keys {
            let uses = [Use::Home, Use::Quiet, Use::Dial];
            what.extend(uses.map(|u| Do::Take(u, key)));
            what.push(Do::Leave(key));
        }
        let mut seen = HashSet::new();
        let mut next = VecDeque::from([Vec::new()]);
        let mut steps = 0;
        while let Some(path) = next.pop_front() {
            for step in &what {
                let mut world = World::new();
                for before in &path {
                    world.step(*before);
                    world.check();
                }
                let path: Vec<Do> = path.iter().chain([step]).copied().collect();
                let shown = path.clone();
                let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let done = world.step(*step);
                    world.check();
                    done
                }));
                let done = done.unwrap_or_else(|_| panic!("after {shown:?}"));
                steps += 1;
                if done && path.len() < 9 && seen.insert(world.looks()) {
                    next.push_back(path);
                }
            }
        }
        eprintln!("{} states, {steps} steps", seen.len());
        assert!(seen.len() > 1000);
    }

    /// Of those that nobody uses at the moment only so many are kept, and not
    /// those used last. One that's in use takes nobody's place.
    #[test]
    fn as_many_as_are_in_use() {
        let mut book = Book::default();
        let start = Instant::now();
        let mut all: Vec<Fake> = Vec::new();
        for i in 0..100 {
            let host = format!("relay+ws://{i}");
            let now = start + Duration::from_secs(i);
            let open = || Ok(Fake::default());
            let (conn, _) = book.take(&host, None, Use::Dial, now, open).unwrap();
            conn.0.borrow_mut().busy = i % 3 == 0;
            all.push(conn);
        }
        let idle: Vec<_> = (0..100).filter(|i| i % 3 != 0).collect();
        let ended = |i: &usize| all[*i].0.borrow().ended;
        assert!(idle[..idle.len() - MAX_IDLE].iter().all(ended));
        // There may have been room to make for the last one.
        assert!(!idle[idle.len() - MAX_IDLE + 1..].iter().any(ended));
        assert!(all.iter().step_by(3).all(|c| !c.0.borrow().ended));
    }
}
