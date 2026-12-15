//! Deterministic seeded RNG for network simulation and chaos fuzzing.

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

/// Thread-safe deterministic RNG wrapper backed by [`ChaCha8Rng`].
///
/// Every random choice inside `fileshare-netsim` (packet loss, jitter,
/// reordering, bit corruption, NAT port allocation, and chaos schedules)
/// goes through a `SimRng` so any failing run can be replayed identically
/// from its printed `u64` seed.
#[derive(Clone, Debug)]
pub struct SimRng {
    seed: u64,
    inner: Arc<Mutex<ChaCha8Rng>>,
}

impl SimRng {
    /// Create a new deterministic RNG from a 64-bit seed.
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            inner: Arc::new(Mutex::new(ChaCha8Rng::seed_from_u64(seed))),
        }
    }

    /// The seed used to initialize this RNG.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Derive an independent child `SimRng` deterministically from the parent.
    pub fn fork(&self) -> Self {
        let child_seed = self.next_u64();
        Self::new(child_seed)
    }

    /// Generate a uniform `u64`.
    pub fn next_u64(&self) -> u64 {
        self.inner.lock().unwrap().random()
    }

    /// Bernoulli trial with probability `p` clamped to `[0.0, 1.0]`.
    pub fn chance(&self, p: f64) -> bool {
        if p <= 0.0 {
            return false;
        }
        if p >= 1.0 {
            return true;
        }
        self.inner.lock().unwrap().random_bool(p)
    }

    /// Uniform `usize` in `[low, high)` (returns `low` if `low >= high`).
    pub fn gen_range_usize(&self, low: usize, high: usize) -> usize {
        if low >= high {
            return low;
        }
        self.inner.lock().unwrap().random_range(low..high)
    }

    /// Uniform `u16` in `[low, high]` inclusive.
    pub fn gen_range_u16_inclusive(&self, low: u16, high: u16) -> u16 {
        if low >= high {
            return low;
        }
        self.inner.lock().unwrap().random_range(low..=high)
    }

    /// Uniform `Duration` in `[0, max]`.
    pub fn gen_duration(&self, max: Duration) -> Duration {
        let ns = max.as_nanos();
        if ns == 0 {
            return Duration::ZERO;
        }
        let sampled = self
            .inner
            .lock()
            .unwrap()
            .random_range(0..=ns.min(u64::MAX as u128) as u64);
        Duration::from_nanos(sampled)
    }

    /// Uniform `Duration` in `[min, max]`.
    pub fn gen_duration_between(&self, min: Duration, max: Duration) -> Duration {
        if max <= min {
            return min;
        }
        min + self.gen_duration(max - min)
    }

    /// Pick a random index `0..len` (panics if `len == 0`).
    pub fn choose_index(&self, len: usize) -> usize {
        self.inner.lock().unwrap().random_range(0..len)
    }

    /// Flip `count` random bits in `buf`.
    pub fn flip_bits(&self, buf: &mut [u8], count: usize) {
        if buf.is_empty() || count == 0 {
            return;
        }
        let mut rng = self.inner.lock().unwrap();
        for _ in 0..count {
            let byte_idx = rng.random_range(0..buf.len());
            let bit = rng.random_range(0..8u8);
            buf[byte_idx] ^= 1u8 << bit;
        }
    }

    /// Generate `len` deterministic random bytes.
    pub fn random_bytes(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut rng = self.inner.lock().unwrap();
        rng.fill(&mut out[..]);
        out
    }
}
