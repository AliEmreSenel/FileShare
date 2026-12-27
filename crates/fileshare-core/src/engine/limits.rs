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

use crate::{manifest::Shared, store::RateLimits, PeerId};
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
    accept_from_contacts: AtomicBool,
    trust: OnceLock<Arc<dyn Trust>>,
    /// Devices that have agreed to pass on what one of them sends the others.
    groups: RwLock<Vec<HashSet<PeerId>>>,
    /// The files being read for sends.
    pub(crate) hashing: Shared,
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
    pub(crate) fn accept_from_contacts(&self) -> bool {
        self.accept_from_contacts.load(Ordering::Relaxed)
    }
    /// What verified contacts send is accepted without asking, except from
    /// those the user wants to be asked about. Counts for what's offered from
    /// now on.
    pub fn set_accept_from_contacts(&self, on: bool) {
        self.accept_from_contacts.store(on, Ordering::Relaxed)
    }
    pub(crate) fn trust(&self) -> Option<&Arc<dyn Trust>> {
        self.trust.get()
    }
    /// From now on it says whose files are taken, whatever is set here. Once, as
    /// long as this lasts.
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

/// How much unused allowance a bucket can save up, in seconds of its rate.
/// It must cover the engine tick, which paces download requests.
const BURST_SECS: f64 = 1.0;

#[derive(Debug, Default)]
pub(crate) struct Bucket {
    tokens: f64,
    last: Option<Instant>,
}

impl Bucket {
    fn refill(&mut self, rate: u64, now: Instant) {
        let burst = (rate as f64 * BURST_SECS).max(1.0);
        self.tokens = match self.last {
            None => burst,
            Some(last) => (self.tokens
                + rate as f64 * now.saturating_duration_since(last).as_secs_f64())
            .min(burst),
        };
        self.last = Some(now);
    }

    /// Bytes that may go now (negative while in debt); `None` if unlimited.
    pub fn available(&mut self, rate: Option<u64>, now: Instant) -> Option<f64> {
        match rate {
            Some(r) if r > 0 => {
                self.refill(r, now);
                Some(self.tokens)
            }
            _ => {
                self.last = None;
                None
            }
        }
    }

    /// Spend `n` bytes, or get some back; returns how long to wait before they
    /// may go.
    pub fn charge(&mut self, rate: Option<u64>, n: i64, now: Instant) -> Duration {
        let Some(tokens) = self.available(rate, now) else {
            return Duration::ZERO;
        };
        self.tokens = tokens - n as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / rate.unwrap() as f64)
        }
    }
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
        let mut b = Bucket::default();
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

    /// In no stretch of time goes more than the rate allows, and what can be
    /// saved up. And nobody waits longer than that takes. For everything that
    /// can be sent in 6 steps: nothing, a little or a lot, at once or later.
    #[test]
    fn nobody_waits_too_long_or_not_long_enough() {
        let start = Instant::now();
        for rate in [1u64, 1000] {
            let (sizes, pauses) = ([0, rate / 4, 3 * rate], [0u64, 100, 3000]);
            for way in 0..9usize.pow(6) / if rate == 1 { 9 } else { 1 } {
                let mut b = Bucket::default();
                let mut now = start;
                let mut sent: Vec<(Instant, u64)> = Vec::new();
                for step in 0..6 {
                    let what = way / 9usize.pow(step) % 9;
                    now += Duration::from_millis(pauses[what / 3]);
                    sent.push((now, sizes[what % 3]));
                    let wait = b.charge(Some(rate), sizes[what % 3] as i64, now);
                    // Of any stretch until now, the one that needs the longest.
                    let mut n = 0;
                    let least = sent.iter().rev().map(|(since, size)| {
                        n += size;
                        let takes = (n as f64 - rate as f64 * BURST_SECS) / rate as f64;
                        takes - (now - *since).as_secs_f64()
                    });
                    let least = least.fold(0.0, f64::max);
                    assert!(
                        (wait.as_secs_f64() - least).abs() < 1e-6,
                        "{sent:?} {wait:?} {least}"
                    );
                }
            }
        }
    }

    #[test]
    fn unlimited_never_waits() {
        let mut b = Bucket::default();
        assert_eq!(b.charge(None, i64::MAX, Instant::now()), Duration::ZERO);
        assert_eq!(b.available(None, Instant::now()), None);
        assert_eq!(tightest([None, Some(5.0), Some(-1.0)]), Some(-1.0));
        assert_eq!(tightest([None, None]), None);
    }
}
