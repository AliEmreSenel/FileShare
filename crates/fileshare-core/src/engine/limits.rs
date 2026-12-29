//! Token buckets for speed limits.
//!
//! A limit can be set for the whole node, for one peer and for one transfer;
//! every byte is charged to each bucket that applies, so whichever limit is
//! lowest is the one that holds, and transfers sharing a node or peer limit
//! share its bandwidth.
//!
//! Buckets may go into debt: a chunk bigger than what is left is still let
//! through, and the time to pay the debt back is the wait before the next
//! one. That keeps the long-run rate exact whatever the chunk size.
//!
//! Relays and TURN count with the same.

use crate::{store::RateLimits, PeerId};
use async_trait::async_trait;
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, RwLock,
    },
    time::Duration,
};
use tokio::time::Instant;

/// Knows more than the user's list of contacts about whose a device is.
#[async_trait]
pub trait Trust: Send + Sync {
    /// Whether what this device sends is taken without asking. The user isn't
    /// asked before this answers.
    async fn takes(&self, peer: &PeerId) -> bool;
}

/// What the whole app has in common: one per process, shared by every node
/// it runs (one per identity), so app-wide limits hold across all of them.
#[derive(Default)]
pub struct SharedPolicy {
    limits: RwLock<RateLimits>,
    /// App-wide upload and download buckets.
    pub(crate) buckets: Mutex<(Bucket, Bucket)>,
    metered: AtomicBool,
    pause_on_metered: AtomicBool,
    trust: OnceLock<Arc<dyn Trust>>,
    /// Devices that have agreed to pass on what one of them sends the others.
    groups: RwLock<Vec<HashSet<PeerId>>>,
}

impl SharedPolicy {
    pub fn new(limits: RateLimits, pause_on_metered: bool) -> Self {
        Self {
            limits: RwLock::new(limits),
            pause_on_metered: AtomicBool::new(pause_on_metered),
            ..Default::default()
        }
    }
    pub fn limits(&self) -> RateLimits {
        *self.limits.read().unwrap()
    }
    pub(crate) fn set_limits(&self, l: RateLimits) {
        *self.limits.write().unwrap() = l;
    }
    pub fn metered(&self) -> bool {
        self.metered.load(Ordering::Relaxed)
    }
    /// Returns whether it changed.
    pub(crate) fn set_metered(&self, m: bool) -> bool {
        self.metered.swap(m, Ordering::Relaxed) != m
    }
    pub fn pause_on_metered(&self) -> bool {
        self.pause_on_metered.load(Ordering::Relaxed)
    }
    pub(crate) fn set_pause_on_metered(&self, on: bool) {
        self.pause_on_metered.store(on, Ordering::Relaxed)
    }
    pub(crate) fn trust(&self) -> Option<&Arc<dyn Trust>> {
        self.trust.get()
    }
    /// From now on it says whose files are taken. Once, as long as this lasts.
    pub fn set_trust(&self, t: Arc<dyn Trust>) {
        let _ = self.trust.set(t);
    }
    /// Who has agreed to pass on what one of them sends the others. Each node has
    /// to be told: `groups_changed`.
    pub fn set_groups(&self, groups: Vec<HashSet<PeerId>>) {
        *self.groups.write().unwrap() = groups;
    }
    pub(crate) fn share(&self, all: &[&PeerId]) -> bool {
        let groups = self.groups.read().unwrap();
        groups.iter().any(|g| all.iter().all(|p| g.contains(p)))
    }
    /// Metered and set to wait for an unmetered network.
    pub(crate) fn holding(&self) -> bool {
        self.metered() && self.pause_on_metered()
    }
}

/// In a billionth of a second a limit lets so many billionths of a byte through: that's
/// a whole number, so nothing is ever rounded.
const NANOS: i128 = 1_000_000_000;

/// What wasn't used of the last second can still be, but never more than `MOST`
/// bytes. It must cover the engine tick, which paces download requests.
#[derive(Debug, Default)]
pub struct Bucket<const MOST: u64 = { u64::MAX }> {
    /// How many billionths of a byte may go. Less than none if there's a debt.
    left: i128,
    /// When that was, and the limit since then.
    since: Option<(Instant, u64)>,
}

impl<const MOST: u64> Bucket<MOST> {
    fn refill(&mut self, rate: u64, now: Instant) {
        let burst = i128::from(rate.min(MOST)) * NANOS;
        self.left = self.since.map_or(burst, |(since, rate)| {
            let more = let_through(rate, now.saturating_duration_since(since));
            self.left.saturating_add(more).min(burst)
        });
        // Whoever came first may have looked at the clock last.
        let since = self.since.map_or(now, |(since, _)| since.max(now));
        self.since = Some((since, rate));
    }

    /// Bytes that may go now (negative while in debt); `None` if unlimited.
    pub fn available(&mut self, rate: Option<u64>, now: Instant) -> Option<f64> {
        self.look(rate, now)?;
        Some(self.left as f64 / NANOS as f64)
    }

    /// What the limit is, if there's one.
    fn look(&mut self, rate: Option<u64>, now: Instant) -> Option<u64> {
        let rate = rate.filter(|rate| *rate > 0);
        match rate {
            Some(rate) => self.refill(rate, now),
            None => self.since = None,
        }
        rate
    }

    /// Spend `n` bytes, or get some back; returns how long to wait before they
    /// may go.
    pub fn charge(&mut self, rate: Option<u64>, n: i64, now: Instant) -> Duration {
        let Some(rate) = self.look(rate, now) else {
            return Duration::ZERO;
        };
        self.left = self.left.saturating_sub(i128::from(n) * NANOS);
        time_for(self.left.min(0).unsigned_abs(), rate)
    }

    /// Whether `n` bytes may go at once, for what doesn't wait. None may if the limit is 0.
    pub fn take(&mut self, rate: u64, n: usize, now: Instant) -> bool {
        self.refill(rate, now);
        let left = self.left - n as i128 * NANOS;
        let may = left >= 0;
        if may {
            self.left = left;
        }
        may
    }

    /// Nothing is owed: a new one would be the same.
    pub fn is_full(&mut self, rate: u64, now: Instant) -> bool {
        self.refill(rate, now);
        self.left == i128::from(rate.min(MOST)) * NANOS
    }
}

fn let_through(rate: u64, long: Duration) -> i128 {
    (long.as_nanos() as i128).saturating_mul(rate.into())
}

/// How long that takes to pay back.
fn time_for(owed: u128, rate: u64) -> Duration {
    let nanos = owed.div_ceil(rate.into());
    Duration::from_nanos(nanos.try_into().unwrap_or(u64::MAX))
}

/// The smallest allowance among buckets; `None` if none limits.
pub(crate) fn tightest(values: impl IntoIterator<Item = Option<f64>>) -> Option<f64> {
    values
        .into_iter()
        .flatten()
        .fold(None, |m: Option<f64>, x| Some(m.map_or(x, |m| m.min(x))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn debt_paces_to_the_rate() {
        let mut b = <Bucket>::default();
        let start = Instant::now();
        let mut sent = 0u64;
        while start.elapsed() < Duration::from_secs(10) {
            let wait = b.charge(Some(100_000), 30_000, Instant::now());
            tokio::time::sleep(wait).await;
            sent += 30_000;
        }
        // One second of burst, then 100 kB/s.
        let rate = (sent as f64 - 100_000.0) / start.elapsed().as_secs_f64();
        assert!((95_000.0..=105_000.0).contains(&rate), "{rate}");
    }

    #[test]
    fn unlimited_never_waits() {
        let mut b = <Bucket>::default();
        assert_eq!(b.charge(None, i64::MAX, Instant::now()), Duration::ZERO);
        assert_eq!(b.available(None, Instant::now()), None);
        assert_eq!(tightest([None, Some(5.0), Some(-1.0)]), Some(-1.0));
        assert_eq!(tightest([None, None]), None);
    }
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::engine::whole::now;

    /// More than some of the limits.
    const MOST: u64 = 10;

    fn burst(rate: u64) -> i128 {
        i128::from(rate.min(MOST)) * NANOS
    }

    /// Any there is, and when it was last looked at.
    fn any(rate: u64) -> (Bucket<MOST>, Instant) {
        let (since, most) = (now(), 1 << 100);
        let left = kani::any_where(|left| (-most..most).contains(left));
        let since_then = Some((since, rate));
        (
            Bucket {
                left,
                since: since_then,
            },
            since,
        )
    }

    /// Some dozen bytes: more is no different, as it's only added and compared.
    const MANY: i128 = 1 << 36;

    static mut LET: Option<(u64, Duration, i128)> = None;

    /// In place of `let_through`: any number, which is noted. Products are hard to prove things about.
    fn some_through(rate: u64, long: Duration) -> i128 {
        let more = kani::any_where(|more| (0..MANY).contains(more));
        unsafe { LET = Some((rate, long, more)) };
        more
    }

    /// From some time on so much was allowed: what may be saved up at most, and since then what the
    /// limit lets through, whatever it was at each time. Whatever goes next, and whenever, it's never
    /// more than that and what's owed for what is on its way now. So that holds for any two times.
    #[kani::proof]
    #[kani::stub(let_through, some_through)]
    fn no_more_goes_than_the_limit_allows() {
        let (was, rate): (u64, u64) = kani::any();
        let ((mut it, since), at) = (any(was), now());
        let (went, allowed): (i128, i128) = kani::any();
        kani::assume((0..MANY).contains(&went) && (0..MANY).contains(&allowed));
        kani::assume((-MANY..MANY).contains(&it.left) && went + it.left <= allowed);
        let n = kani::any_where(|n: &i8| (-16..16).contains(n));
        let goes = if rate > 0 && (n < 0 || kani::any()) {
            it.charge(Some(rate), n.into(), at);
            true
        } else {
            kani::assume(n >= 0);
            let goes = it.take(rate, n as usize, at);
            assert!(!goes || it.left >= 0, "it owes something");
            goes
        };
        let went = went + if goes { i128::from(n) * NANOS } else { 0 };
        let (of, long, more) = unsafe { LET.unwrap() };
        assert!(of == was && long == at.saturating_duration_since(since));
        assert!(went + it.left <= allowed + more);
        assert!(n < 0 || it.left <= burst(rate), "more is saved up");
        assert!(it.since == Some((at.max(since), rate)));
        kani::cover!(it.left < 0, "it owes something");
        kani::cover!(!goes, "it's refused");
        kani::cover!(n < 0, "some is given back");
        kani::cover!(it.left > 0 && n > 0 && rate > was, "something is left");
    }

    /// Those of which it's proven, as products of any two are hard to prove things about.
    const SOME: [u64; 7] = [1, 3, 10, 1_000, 125_000, 999_999_937, u64::MAX];

    /// Each billionth of a second counts, so however often it's looked at, it's as much.
    #[kani::proof]
    #[kani::unwind(8)]
    fn nothing_is_rounded() {
        for rate in SOME {
            let long = kani::any::<u16>().into();
            let (one, more) = (Duration::new(0, long), Duration::new(0, long + 1));
            assert!(let_through(rate, more) - let_through(rate, one) == i128::from(rate));
            assert!(let_through(rate, Duration::from_secs(1)) == i128::from(rate) * NANOS);
            kani::cover!(one.is_zero());
        }
    }

    /// Whoever waits as long as it says owes nothing then, and still does just before that.
    #[kani::proof]
    #[kani::unwind(8)]
    fn it_waits_as_long_as_it_has_to() {
        for rate in SOME {
            let owed: u128 = kani::any::<u32>().into();
            let nanos = time_for(owed, rate).as_nanos();
            assert!(nanos * u128::from(rate) >= owed);
            assert!(nanos == 0 || (nanos - 1) * u128::from(rate) < owed);
            kani::cover!(nanos > 1);
        }
    }

    /// The time before it was changed counts as it was, and from then on it's the new one. Whatever
    /// the numbers are, and also if the clock seems to go back.
    #[kani::proof]
    fn a_limit_counts_from_when_it_was_changed() {
        let (was, rate): (u64, Option<u64>) = kani::any();
        let (mut it, since) = any(was);
        let (left, at) = (it.left, now());
        it.available(rate, at);
        match rate.filter(|rate| *rate > 0) {
            Some(rate) => {
                assert!(it.left <= burst(rate));
                assert!(at > since || it.left == left.min(burst(rate)));
                assert!(it.since == Some((at.max(since), rate)));
            }
            None => {
                assert!(it.charge(rate, kani::any(), at).is_zero());
                // It begins with as much as a new one.
                let next = kani::any_where(|rate| *rate > 0);
                it.available(Some(next), at);
                assert!(it.left == burst(next));
            }
        }
        kani::cover!(rate > Some(was) && it.left < 0, "a higher one");
        kani::cover!(rate == Some(0), "none");
        kani::cover!(
            rate.is_some_and(|rate| rate > 0 && rate < was) && at < since,
            "a lower one"
        );
    }
}
