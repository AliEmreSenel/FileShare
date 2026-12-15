//! Retry policy: capped exponential backoff with jitter, retrying forever
//! unless the user cancels. Network outages of any length are survivable.

use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Backoff {
    pub base: Duration,
    pub max: Duration,
    pub factor: f64,
    attempt: u32,
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(Duration::from_millis(500), Duration::from_secs(60))
    }
}

impl Backoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            factor: 2.0,
            attempt: 0,
        }
    }

    /// Delay before the next attempt; grows until `max`, with ±25 % jitter so
    /// many clients recovering from the same outage don't stampede a relay.
    pub fn next_delay(&mut self) -> Duration {
        let exp = self.factor.powi(self.attempt.min(30) as i32);
        self.attempt = self.attempt.saturating_add(1);
        let d = (self.base.as_secs_f64() * exp).min(self.max.as_secs_f64());
        let mut r = [0u8; 2];
        let _ = getrandom::fill(&mut r);
        let jitter = 0.75 + (u16::from_le_bytes(r) as f64 / u16::MAX as f64) * 0.5;
        Duration::from_secs_f64((d * jitter).min(self.max.as_secs_f64() * 1.25))
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    pub fn attempts(&self) -> u32 {
        self.attempt
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn grows_and_caps() {
        let mut b = Backoff::new(Duration::from_millis(100), Duration::from_secs(2));
        let ds: Vec<_> = (0..20).map(|_| b.next_delay()).collect();
        assert!(ds[0] <= Duration::from_millis(125));
        assert!(ds.iter().all(|d| *d <= Duration::from_millis(2500)));
        assert!(ds[19] >= Duration::from_millis(1500));
        b.reset();
        assert!(b.next_delay() <= Duration::from_millis(125));
    }
}
