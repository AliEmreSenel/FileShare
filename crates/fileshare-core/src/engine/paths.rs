//! Sharing transfers between every path to a device: Wi-Fi or LAN, a
//! relay, Bluetooth.
//!
//! The receiver measures how fast each path delivers and gives every chunk
//! to the one that has it here soonest, so a slow path adds its share and
//! never holds the others up. A path that goes silent loses its chunks to
//! the others within seconds, well before its connection is given up on.

use crate::transport::{Address, LinkInfo};
use std::time::Duration;
use tokio::time::Instant;

/// How a path gets to the device, best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Kind {
    Direct,
    Relayed,
    /// Bluetooth: slow, but there without any network.
    Nearby,
}

impl Kind {
    pub fn of(link: &LinkInfo) -> Self {
        match link {
            l if l.relayed => Self::Relayed,
            l if l.transport == crate::transport::BLE => Self::Nearby,
            _ => Self::Direct,
        }
    }

    pub fn of_address(a: &Address) -> Self {
        match a.scheme() {
            s if s.starts_with("relay+") => Self::Relayed,
            crate::transport::BLE => Self::Nearby,
            _ => Self::Direct,
        }
    }

    /// Whether a transfer running over paths of these kinds should get one
    /// of this kind as well. A relay is only for want of a direct path.
    pub fn is_missing(self, have: &[Kind]) -> bool {
        !have.contains(&self) && (self != Self::Relayed || !have.contains(&Self::Direct))
    }
}

/// Ask a path for this much ahead: enough to keep it busy, little enough
/// to move elsewhere quickly.
const AHEAD: f64 = 4.0;
/// Chunks for a path before its speed is known: alone, and next to others.
const FIRST: usize = 4;
const PROBE: usize = 2;
/// A path adding less than one part in this many isn't worth its airtime
/// (Bluetooth shares an antenna with Wi-Fi). It stays open as a spare.
const WORTH: f64 = 50.0;
/// How long a benched path waits for another try.
const BENCH: Duration = Duration::from_secs(10);
/// Measure over at least this long once there is a first measurement.
const SAMPLE: Duration = Duration::from_millis(500);

/// How fast a path delivers, in bytes per second.
#[derive(Default)]
pub(super) struct Speed {
    rate: Option<f64>,
    since: Option<Instant>,
    bytes: u64,
    heard: Option<Instant>,
    benched: Option<Instant>,
}

impl Speed {
    /// An idle path was asked for chunks: its time counts from now.
    pub fn asked(&mut self, now: Instant) {
        self.since = Some(now);
        self.heard = Some(now);
        self.bytes = 0;
    }

    pub fn arrived(&mut self, now: Instant, len: u64) {
        self.heard = Some(now);
        self.benched = None;
        self.bytes += len;
        let Some(since) = self.since else { return };
        let took = now.duration_since(since);
        if self.rate.is_some() && took < SAMPLE {
            return;
        }
        let measured = self.bytes as f64 / took.as_secs_f64().max(1e-3);
        self.rate = Some(self.rate.map_or(measured, |r| (r + measured) / 2.0));
        self.since = Some(now);
        self.bytes = 0;
    }

    /// Whether a path that owes us chunks has gone quiet for too long.
    fn is_silent(&self, now: Instant, chunk: u64) -> bool {
        let patience = match self.rate {
            Some(r) => Duration::from_secs_f64((4.0 * chunk as f64 / r).clamp(2.0, 60.0)),
            None => Duration::from_secs(8),
        };
        self.heard.is_some_and(|t| now.duration_since(t) > patience)
    }

    pub fn bench(&mut self, now: Instant) {
        self.rate = None;
        self.benched = Some(now + BENCH);
    }
}

/// A path as chunks are handed out.
#[derive(Clone, Debug)]
pub(super) struct Lane {
    pub sess: u64,
    pub rate: Option<f64>,
    /// Chunks asked for and not here yet.
    pub chunks: usize,
    pub queued: u64,
    pub benched: bool,
    pub silent: bool,
    pub was_idle: bool,
}

impl Lane {
    pub fn new(sess: u64, speed: &Speed, now: Instant, chunks: usize, queued: u64) -> Self {
        Self {
            sess,
            rate: speed.rate,
            chunks,
            queued,
            benched: speed.benched.is_some_and(|t| t > now),
            was_idle: chunks == 0,
            silent: chunks > 0 && speed.is_silent(now, queued / chunks as u64),
        }
    }

    pub fn add(&mut self, len: u64) {
        self.chunks += 1;
        self.queued += len;
    }

    pub fn remove(&mut self, len: u64) {
        self.chunks = self.chunks.saturating_sub(1);
        self.queued = self.queued.saturating_sub(len);
    }

    /// Seconds until `len` more bytes would be here, if that's known.
    pub fn finish(&self, len: u64) -> Option<f64> {
        self.rate.map(|r| (self.queued + len) as f64 / r.max(1.0))
    }

    fn has_room(&self, len: u64) -> bool {
        self.chunks < PROBE || self.finish(len).is_some_and(|t| t <= AHEAD)
    }
}

/// The path to ask for the next chunk of `len` bytes, with `left` bytes of
/// the transfer still to come. None: every path has enough to do.
pub(super) fn pick(lanes: &[Lane], len: u64, left: u64) -> Option<usize> {
    // With every path benched, any of them is better than none.
    let all_benched = lanes.iter().all(|l| l.benched);
    let on = || {
        let all = lanes.iter().enumerate();
        all.filter(move |(_, l)| all_benched || !l.benched)
    };
    let fastest = on()
        .filter_map(|(i, l)| Some((i, l.rate?)))
        .max_by(|a, b| a.1.total_cmp(&b.1));
    let first = if fastest.is_none() { FIRST } else { PROBE };
    let unknown = on().filter(|(_, l)| l.rate.is_none() && l.chunks < first);
    if let Some((i, _)) = unknown.min_by_key(|(_, l)| l.chunks) {
        return Some(i);
    }
    let (fastest, top) = fastest?;
    // When it's all here if every path keeps going: a chunk that takes
    // longer on its own would only delay the end.
    let end = left as f64 / on().filter_map(|(_, l)| l.rate).sum::<f64>().max(1.0);
    on().filter(|(_, l)| l.has_room(len))
        .filter_map(|(i, l)| Some((i, l.rate?, l.finish(len)?)))
        .filter(|&(i, rate, finish)| i == fastest || (rate * WORTH >= top && finish <= end))
        .min_by(|a, b| a.2.total_cmp(&b.2))
        .map(|(i, ..)| i)
}

/// An idle path that would have a chunk of `len` bytes here in less than
/// half the time it still takes on path `on`.
pub(super) fn rescuer(lanes: &[Lane], on: usize, len: u64, asked: Duration) -> Option<usize> {
    let wait = match lanes[on].finish(0) {
        Some(t) => t,
        None if asked > Duration::from_secs(1) => f64::INFINITY,
        None => return None,
    };
    let idle = lanes.iter().enumerate();
    idle.filter(|&(i, l)| i != on && !l.benched && l.has_room(len))
        .filter_map(|(i, l)| Some((i, l.finish(len)?)))
        .filter(|&(_, t)| t * 2.0 < wait)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(i, _)| i)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEN: u64 = 256 * 1024;

    fn lane(rate: Option<f64>) -> Lane {
        Lane {
            sess: 0,
            rate,
            chunks: 0,
            queued: 0,
            benched: false,
            silent: false,
            was_idle: true,
        }
    }

    /// Hand out chunks until every path has enough.
    fn hand_out(lanes: &mut [Lane], left: u64) -> Vec<usize> {
        while let Some(i) = pick(lanes, LEN, left) {
            lanes[i].add(LEN);
        }
        lanes.iter().map(|l| l.chunks).collect()
    }

    #[test]
    fn chunks_go_where_they_arrive_soonest() {
        // A relay at 500 kB/s and Bluetooth at 60 kB/s: both help...
        let two = [lane(Some(500e3)), lane(Some(60e3))];
        let got = hand_out(&mut two.clone(), 100 << 20);
        assert!(got[0] >= 7 && (1..=2).contains(&got[1]), "{got:?}");
        // ...but not for the last few chunks, which the relay has first.
        let got = hand_out(&mut two.clone(), 4 * LEN);
        assert_eq!(got[1], 0, "{got:?}");
        // On fast Wi-Fi, Bluetooth is only a spare.
        let got = hand_out(&mut [lane(Some(20e6)), lane(Some(60e3))], 10 << 30);
        assert_eq!(got[1], 0, "{got:?}");
        // Similar paths share.
        let got = hand_out(&mut [lane(Some(4e6)), lane(Some(3e6))], 1 << 30);
        assert!(got[0] > got[1] && got[1] > 30, "{got:?}");
    }

    #[test]
    fn new_and_benched_paths() {
        // Alone and unmeasured, then unmeasured next to one that is.
        assert_eq!(hand_out(&mut [lane(None)], 1 << 30), [FIRST]);
        let got = hand_out(&mut [lane(Some(500e3)), lane(None)], 1 << 30);
        assert_eq!(got[1], PROBE);
        // A benched path gets nothing while another works.
        let mut benched = lane(None);
        benched.benched = true;
        let got = hand_out(&mut [benched.clone(), lane(Some(500e3))], 1 << 30);
        assert_eq!(got[0], 0);
        assert_eq!(hand_out(&mut [benched], 1 << 30), [FIRST]);
    }

    #[test]
    fn idle_paths_take_over_what_is_stuck() {
        let mut lanes = [lane(Some(500e3)), lane(Some(50e3))];
        lanes[1].add(LEN);
        assert_eq!(rescuer(&lanes, 1, LEN, Duration::ZERO), Some(0));
        assert_eq!(rescuer(&lanes, 0, LEN, Duration::ZERO), None);
        lanes[1].rate = None;
        assert_eq!(rescuer(&lanes, 1, LEN, Duration::ZERO), None);
        assert_eq!(rescuer(&lanes, 1, LEN, Duration::from_secs(2)), Some(0));
    }

    #[tokio::test(start_paused = true)]
    async fn speed_is_measured_and_silence_noticed() {
        let mut s = Speed::default();
        s.asked(Instant::now());
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(250)).await;
            s.arrived(Instant::now(), 25_000);
        }
        let rate = s.rate.unwrap();
        assert!((95e3..105e3).contains(&rate), "{rate}");
        assert!(!s.is_silent(Instant::now(), 25_000));
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(s.is_silent(Instant::now(), 25_000));
    }

    #[test]
    fn which_paths_to_add() {
        use Kind::*;
        let missing = |have: &[Kind]| {
            let mut all = vec![Direct, Relayed, Nearby];
            all.retain(|k| k.is_missing(have));
            all
        };
        assert_eq!(missing(&[Direct]), [Nearby]);
        assert_eq!(missing(&[Relayed]), [Direct, Nearby]);
        assert_eq!(missing(&[Nearby]), [Direct, Relayed]);
        assert_eq!(missing(&[Direct, Nearby]), []);
    }
}
