//! How fast to send over QUIC.

use quinn_proto::{
    congestion::{Controller, ControllerFactory, ControllerMetrics, Cubic, CubicConfig},
    RttEstimator,
};
use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

/// Cubic, which is what others use too, except that it slows down for a reason:
/// if what's sent has to queue, or if a lot is lost. Every connection by radio
/// or over a long way loses a packet now and then. Cubic slows down for each,
/// and with one in a thousand lost gets a tenth of what a line of 100 Mbit/s
/// would take when an answer takes 100 ms.
///
/// It also stops growing quickly once that no longer makes it faster, before
/// the queue is full and everybody has to wait in it.
#[derive(Clone)]
struct Steady {
    cubic: Cubic,
    /// When it was too much last.
    slowed: Option<Instant>,
    /// Bytes that were sent and lost since then: later ones count more.
    sent: u64,
    lost: u64,
    /// How long an answer takes if there's no queue.
    least: Duration,
    /// Since when this round goes: one is about as long as an answer takes.
    round: Instant,
    /// The least an answer took in this one, and in the one before.
    took: [Duration; 2],
    /// Bytes that arrived in this one, and in a second of the one before.
    came: u64,
    pace: f64,
}

/// More than one in so many lost is too much.
const LOST: u64 = 50;
/// As much says nothing yet.
const FEW: u64 = 256 << 10;

impl Steady {
    /// Whether something queued if that's the least an answer took.
    fn queues(&self, took: Duration) -> bool {
        let more = (self.least / 4).max(Duration::from_millis(5));
        took != Duration::MAX && took > self.least.saturating_add(more)
    }

    fn slow_down(&mut self, now: Instant, sent: Instant, all: bool, lost: u64) {
        self.slowed = Some(now);
        (self.sent, self.lost) = (0, 0);
        self.cubic.on_congestion_event(now, sent, all, lost);
    }

    fn next_round(&mut self, now: Instant) {
        let pace = self.came as f64 / (now - self.round).as_secs_f64();
        let faster = pace > self.pace * 1.25;
        if self.slowed.is_none() && !faster && self.queues(self.took[0]) {
            self.slow_down(now, now, false, 0);
        }
        (self.round, self.came, self.pace) = (now, 0, pace);
        self.took = [Duration::MAX, self.took[0]];
        if self.sent > FEW {
            self.sent /= 2;
            self.lost /= 2;
        }
    }
}

impl Controller for Steady {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        self.sent += bytes;
        self.cubic.on_sent(now, bytes, last);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let took = now.saturating_duration_since(sent);
        self.least = self.least.min(took);
        self.took[0] = self.took[0].min(took);
        self.came += bytes;
        if now.saturating_duration_since(self.round) > rtt.get() {
            self.next_round(now);
        }
        self.cubic.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(&mut self, now: Instant, on_its_way: u64, app_limited: bool, last: Option<u64>) {
        self.cubic.on_end_acks(now, on_its_way, app_limited, last);
    }

    /// `all`: nothing at all arrives any more. Nothing `lost`: someone on the way
    /// says that it's too much.
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, all: bool, lost: u64) {
        if self.slowed.is_some_and(|at| sent <= at) {
            return;
        }
        self.lost += lost;
        let few = self.lost * LOST < self.sent + FEW;
        let queues = self.queues(self.took[0].min(self.took[1]));
        if all || lost == 0 || queues || !few {
            self.slow_down(now, sent, all, lost);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.cubic.on_mtu_update(mtu);
    }

    fn window(&self) -> u64 {
        self.cubic.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.cubic.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.cubic.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

struct New(Arc<CubicConfig>);

impl ControllerFactory for New {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Steady {
            cubic: Cubic::new(self.0.clone(), now, mtu),
            slowed: None,
            sent: 0,
            lost: 0,
            least: Duration::MAX,
            round: now,
            took: [Duration::MAX; 2],
            came: 0,
            pace: 0.,
        })
    }
}

/// How fast to send over QUIC, for `congestion_controller_factory`.
pub fn pace() -> Arc<dyn ControllerFactory + Send + Sync> {
    Arc::new(New(Arc::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Anything can get lost, also before there was any answer.
    #[test]
    fn it_slows_down_for_a_reason() {
        let now = Instant::now();
        let after = |ms| now + Duration::from_millis(ms);
        let mut it = pace().build(now, 1200);
        let at_first = it.window();
        it.on_sent(now, 12_000, 9);
        it.on_congestion_event(after(100), now, false, 1200);
        assert_eq!(it.window(), at_first, "one packet");
        it.on_congestion_event(after(200), after(1), false, 12_000);
        let slower = it.window();
        assert!(slower < at_first, "all of them");
        it.on_congestion_event(after(300), after(2), false, 12_000);
        assert_eq!(it.window(), slower, "these were sent before it slowed down");
        it.on_congestion_event(after(400), after(201), false, 0);
        assert!(it.window() < slower, "someone on the way says so");
        it.on_congestion_event(after(500), after(401), true, 1200);
        assert_eq!(it.window(), 2400, "nothing arrives");
    }
}
