//! What the app moves over the network and to and from disk, second by
//! second, for an activity monitor (like a game launcher's download page).
//!
//! One meter per process: every node (identity) in it adds to the same
//! counts, which is what "how much is FileShare using" means to a user.

use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
    time::Instant,
};

/// Seconds of history kept.
pub const HISTORY_SECS: usize = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Io {
    /// Received from peers.
    NetIn,
    /// Sent to peers.
    NetOut,
    /// Read from disk: files being sent, hashed or checked.
    DiskRead,
    /// Written to disk: files being received.
    DiskWrite,
}

/// Bytes moved in some span of time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivitySample {
    pub net_in: u64,
    pub net_out: u64,
    pub disk_read: u64,
    pub disk_write: u64,
}

impl ActivitySample {
    fn add(&mut self, io: Io, n: u64) {
        let v = match io {
            Io::NetIn => &mut self.net_in,
            Io::NetOut => &mut self.net_out,
            Io::DiskRead => &mut self.disk_read,
            Io::DiskWrite => &mut self.disk_write,
        };
        *v = v.saturating_add(n);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivitySnapshot {
    /// One entry per second, oldest first, ending with the last full
    /// second. Seconds before the app started count as zero.
    pub per_second: Vec<ActivitySample>,
    /// Everything since the app started.
    pub totals: ActivitySample,
    pub uptime_secs: u64,
}

pub struct ActivityMeter {
    start: Instant,
    ring: Mutex<Ring>,
}

#[derive(Default)]
struct Ring {
    /// (second since start, bytes in it), oldest first, no gaps filled.
    secs: VecDeque<(u64, ActivitySample)>,
    totals: ActivitySample,
}

impl Default for ActivityMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl ActivityMeter {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            ring: Mutex::new(Ring::default()),
        }
    }

    pub fn add(&self, io: Io, n: usize) {
        if n == 0 {
            return;
        }
        let mut r = self.ring.lock().unwrap();
        // Read the clock under the lock so seconds arrive in order.
        let sec = self.start.elapsed().as_secs();
        r.add_at(sec, io, n as u64);
    }

    /// The last `secs` full seconds (at most [`HISTORY_SECS`]).
    pub fn snapshot(&self, secs: usize) -> ActivitySnapshot {
        let r = self.ring.lock().unwrap();
        r.snapshot_at(self.start.elapsed().as_secs(), secs)
    }
}

impl Ring {
    fn add_at(&mut self, sec: u64, io: Io, n: u64) {
        self.totals.add(io, n);
        match self.secs.back_mut() {
            Some((s, v)) if *s == sec => v.add(io, n),
            _ => {
                let mut v = ActivitySample::default();
                v.add(io, n);
                self.secs.push_back((sec, v));
            }
        }
        while self
            .secs
            .front()
            .is_some_and(|(s, _)| s + (HISTORY_SECS as u64) < sec)
        {
            self.secs.pop_front();
        }
    }

    fn snapshot_at(&self, now: u64, secs: usize) -> ActivitySnapshot {
        let secs = secs.min(HISTORY_SECS) as u64;
        let mut per_second = Vec::with_capacity(secs as usize);
        let mut it = self.secs.iter().peekable();
        // Seconds now-secs .. now-1; `now` itself is still filling up.
        for k in (1..=secs).rev() {
            let Some(s) = now.checked_sub(k) else {
                per_second.push(ActivitySample::default());
                continue;
            };
            while it.peek().is_some_and(|(t, _)| *t < s) {
                it.next();
            }
            match it.peek() {
                Some((t, v)) if *t == s => per_second.push(*v),
                _ => per_second.push(ActivitySample::default()),
            }
        }
        ActivitySnapshot {
            per_second,
            totals: self.totals,
            uptime_secs: now,
        }
    }
}

/// This process's meter.
pub fn meter() -> &'static ActivityMeter {
    static M: OnceLock<ActivityMeter> = OnceLock::new();
    M.get_or_init(ActivityMeter::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seconds_line_up_and_gaps_are_zero() {
        let mut r = Ring::default();
        r.add_at(0, Io::NetIn, 100);
        r.add_at(0, Io::NetIn, 50);
        r.add_at(2, Io::DiskWrite, 7);
        r.add_at(3, Io::NetOut, 1);
        let s = r.snapshot_at(3, 5);
        assert_eq!(s.per_second.len(), 5);
        // now=3: seconds -2, -1 (before start), 0, 1, 2. Second 3 is still open.
        assert_eq!(s.per_second[0], ActivitySample::default());
        assert_eq!(s.per_second[2].net_in, 150);
        assert_eq!(s.per_second[3], ActivitySample::default());
        assert_eq!(s.per_second[4].disk_write, 7);
        assert_eq!(
            s.totals,
            ActivitySample {
                net_in: 150,
                net_out: 1,
                disk_read: 0,
                disk_write: 7
            }
        );
    }

    #[test]
    fn old_seconds_are_dropped_but_totals_stay() {
        let mut r = Ring::default();
        for s in 0..1000 {
            r.add_at(s, Io::DiskRead, 1);
        }
        assert!(r.secs.len() <= HISTORY_SECS + 1);
        let s = r.snapshot_at(1000, 10_000);
        assert_eq!(s.per_second.len(), HISTORY_SECS);
        assert!(s.per_second.iter().all(|v| v.disk_read == 1));
        assert_eq!(s.totals.disk_read, 1000);
    }

    #[test]
    fn the_process_meter_counts() {
        let before = meter().snapshot(1).totals.net_out;
        meter().add(Io::NetOut, 10);
        assert!(meter().snapshot(1).totals.net_out >= before + 10);
    }
}
