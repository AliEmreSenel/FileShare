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
/// But not before that: someone may still be about to use it.
const NEW: Duration = Duration::from_secs(60);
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
