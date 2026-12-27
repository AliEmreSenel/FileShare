//! Sharing transfers between every path to a device: each network the
//! machine is on, each relay, Bluetooth.
//!
//! The receiver measures how fast each path delivers and gives every chunk
//! to the one that has it here soonest, so a slow path adds its share and
//! never holds the others up. A path that goes silent loses its chunks to
//! the others within seconds, well before its connection is given up on.

use crate::{
    interface::Interface,
    transport::{Address, LinkInfo},
};
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::Duration,
};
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
}

/// The host a relay is on, from an address or the remote of a link: the same
/// for its WebSocket and QUIC ports.
pub(super) fn relay_host(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or_default();
    let host = authority.rsplit('@').next().unwrap_or_default();
    match host.rsplit_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    }
}

/// A path worth having next to the ones there are.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Want {
    Any(Kind),
    /// Through the relay on this host.
    Through(String),
    /// Over this interface of ours.
    Over(Kind, Interface),
}

impl Want {
    pub fn suits(&self, a: &Address) -> bool {
        match self {
            Self::Any(kind) | Self::Over(kind, _) => Kind::of_address(a) == *kind,
            Self::Through(host) => {
                Kind::of_address(a) == Kind::Relayed && relay_host(a.as_str()) == host
            }
        }
    }

    pub fn from(&self) -> Option<&Interface> {
        match self {
            Self::Over(_, i) => Some(i),
            _ => None,
        }
    }
}

/// How many more paths there may be to a device.
pub(super) enum Room {
    Free(usize),
    /// There are enough, but so many are `poor`. And there may be some to `spare`
    /// until it's known which are the best.
    Full {
        poor: usize,
        spare: usize,
    },
}

/// Relays that were tried for a device: there may be better ones.
#[derive(Default)]
pub(super) struct Tried {
    hosts: HashSet<String>,
    /// The fastest that anything came so far.
    pub best: f64,
    /// When that was looked for last.
    pub last: Option<Instant>,
    /// Whether hardly anything came over any of them then.
    pub poor: bool,
}

impl Tried {
    /// Those that are in use are known as well, however they came about.
    pub fn knows<'a>(&mut self, have: impl Iterator<Item = &'a LinkInfo>) {
        let relays = have.filter(|l| Kind::of(l) == Kind::Relayed);
        self.hosts
            .extend(relays.map(|l| relay_host(&l.remote).into()));
    }

    /// What to try now of what's wanted, with `room` for so many more relays: those
    /// first that weren't yet. If there are enough, these only, and what's direct:
    /// as many as aren't worth keeping, or as could still be better.
    pub fn next(&mut self, wanted: Vec<Want>, room: Room) -> Vec<Want> {
        let host = |w: &Want| match w {
            Want::Through(host) => Some(host.clone()),
            _ => None,
        };
        let (mut relays, mut all): (Vec<_>, Vec<_>) =
            wanted.into_iter().partition(|w| host(w).is_some());
        let was_tried = |w: &Want, hosts: &HashSet<String>| hosts.contains(&host(w).unwrap());
        let full = matches!(room, Room::Full { .. });
        let known = relays.iter().all(|w| was_tried(w, &self.hosts));
        let room = match room {
            Room::Free(room) => room,
            Room::Full { poor, .. } if known => poor,
            Room::Full { poor, spare } => poor.max(spare),
        };
        if known && room > 0 {
            self.hosts.clear();
        }
        relays.sort_by_key(|w| was_tried(w, &self.hosts));
        if full {
            relays.retain(|w| !was_tried(w, &self.hosts));
            all.retain(|w| *w == Want::Any(Kind::Direct));
        }
        relays.truncate(room);
        self.hosts.extend(relays.iter().filter_map(host));
        all.extend(relays);
        all
    }
}

/// What to add to the paths `have`, for a device with these `addresses` and
/// a machine with these `interfaces`: one directly over each of our
/// networks (the other side sees to its own), or through each relay while
/// nothing is direct, and one over Bluetooth.
pub(super) fn wanted<'a>(
    have: &[LinkInfo],
    addresses: impl Iterator<Item = &'a Address>,
    interfaces: &[Interface],
) -> Vec<Want> {
    let of = |kind| have.iter().filter(move |l| Kind::of(l) == kind);
    let has = |kind| of(kind).next().is_some();
    let mut out = Vec::new();
    if !has(Kind::Direct) {
        out.push(Want::Any(Kind::Direct));
    }
    if !has(Kind::Nearby) {
        out.push(Want::Any(Kind::Nearby));
    }
    let kind = if has(Kind::Direct) {
        Kind::Direct
    } else {
        for a in addresses.filter(|a| Kind::of_address(a) == Kind::Relayed) {
            let want = Want::Through(relay_host(a.as_str()).into());
            let used =
                of(Kind::Relayed).any(|l| want == Want::Through(relay_host(&l.remote).into()));
            if !used && !out.contains(&want) {
                out.push(want);
            }
        }
        Kind::Relayed
    };
    // Which one a path uses isn't always known. It counts for the first
    // that nothing is known to use.
    let unknown = of(kind).filter(|l| l.via.is_none()).count();
    if has(kind) {
        let free = interfaces
            .iter()
            .filter(|i| !of(kind).any(|l| l.via.as_ref() == Some(&i.name)));
        out.extend(free.skip(unknown).map(|i| Want::Over(kind, i.clone())));
    }
    out
}

/// Ask a path for this much ahead: enough to keep it busy, little enough
/// to move elsewhere quickly.
const AHEAD: f64 = 4.0;
/// Of what came in that time only one part in this many, where someone else may
/// have it by then: the first of a transfer often comes much faster than the
/// rest.
const CAREFUL: f64 = 4.0;
/// Chunks for a path before its speed is known: alone, and next to others.
const FIRST: usize = 4;
const PROBE: usize = 2;
/// A path adding less than one part in this many isn't worth its airtime
/// (Bluetooth shares an antenna with Wi-Fi). It stays open as a spare.
const WORTH: f64 = 50.0;
/// One that's so many times slower than the best isn't worth keeping if there's
/// something else to try.
const POOR: f64 = 10.0;
/// How long a path whose speed isn't known yet may take to answer, if there are
/// others.
pub(super) const PATIENCE: Duration = Duration::from_secs(8);
/// How long a benched path waits for another try.
const BENCH: Duration = Duration::from_secs(10);
/// Measure over at least this long once there is a first measurement.
const SAMPLE: Duration = Duration::from_millis(500);

/// Bytes that show a chunk is on its way: more than a few pings add up to.
const PIECE: u64 = 2048;

/// How fast a path delivers, in bytes per second.
#[derive(Default)]
pub(super) struct Speed {
    rate: Option<f64>,
    since: Option<Instant>,
    bytes: u64,
    heard: Option<Instant>,
    benched: Option<Instant>,
    /// Nothing came for too long. If it's so on all paths, none is benched.
    pub silent: bool,
    /// Everything the path received, parts of a chunk included.
    received: Arc<AtomicU64>,
    /// What that was at `heard`.
    received_heard: u64,
    /// What that was at some time since then, for how fast it is now.
    lately: Option<(Instant, u64)>,
    /// When the latest request that was answered was made.
    answered: Option<Instant>,
    /// Bytes that came in about the last [`AHEAD`] seconds, as of then.
    recent: Option<(f64, Instant)>,
}

impl Speed {
    pub fn received(&self) -> u64 {
        self.received.load(Relaxed)
    }

    pub fn new(received: Arc<AtomicU64>) -> Self {
        Self {
            received,
            ..Self::default()
        }
    }

    /// An idle path was asked for chunks: its time counts from now.
    pub fn asked(&mut self, now: Instant) {
        self.hear(now);
        self.start(now);
    }

    fn start(&mut self, now: Instant) {
        self.since = Some(now);
        self.bytes = 0;
        self.lately = Some((now, self.received.load(Relaxed)));
    }

    fn hear(&mut self, now: Instant) {
        self.heard = Some(now);
        self.received_heard = self.received.load(Relaxed);
    }

    /// Note the pieces that came since the last look.
    pub fn look(&mut self, now: Instant) {
        let received = self.received.load(Relaxed);
        if received - self.received_heard >= PIECE {
            self.hear(now);
        }
        // What came long ago counts for less and less.
        if let Some((at, was)) = &mut self.lately {
            let took = now.duration_since(*at).as_secs_f64();
            if took > AHEAD {
                *was = received - ((received - *was) as f64 * AHEAD / took) as u64;
                *at = now - Duration::from_secs_f64(AHEAD);
            }
        }
    }

    /// Whether what was asked of the path at `asked` is still on its way,
    /// however long it takes: pieces keep coming, and nothing asked for
    /// later came first (a path answers in order).
    pub fn is_coming(&self, now: Instant, asked: Instant, timeout: Duration) -> bool {
        self.answered.is_none_or(|t| t <= asked)
            && (self.heard).is_some_and(|t| t > asked && now.duration_since(t) < timeout)
    }

    /// How fast it is, as far as that's known.
    pub fn rate(&self, now: Instant) -> Option<f64> {
        self.rate.or_else(|| self.so_far(now))
    }

    /// The same for now: a path that's `behind` with what we asked it for is as fast
    /// as that comes, however little it is.
    pub fn pace(&self, now: Instant, behind: bool) -> Option<f64> {
        let lately = self.lately.filter(|_| behind);
        let lately = lately.map(|(at, was)| (now.duration_since(at), self.received() - was));
        let lately = lately.filter(|(took, _)| took.as_secs_f64() >= AHEAD);
        let lately = lately.map(|(took, bytes)| bytes as f64 / took.as_secs_f64());
        lately.or_else(|| self.rate(now))
    }

    /// Whether it's not worth keeping if there may be better ones.
    pub fn is_poor(&self, now: Instant, best: f64, behind: bool) -> bool {
        let slow = |pace| pace * POOR < best;
        self.silent || self.is_benched(now) || self.pace(now, behind).is_some_and(slow)
    }

    /// Whether something of a transfer came over it.
    pub fn has_worked(&self) -> bool {
        self.recent.is_some()
    }

    /// The speed of a path whose first chunk is still on its way.
    fn so_far(&self, now: Instant) -> Option<f64> {
        let (at, was) = self.lately?;
        let took = now.duration_since(at);
        let bytes = self.received.load(Relaxed) - was;
        (took >= SAMPLE && bytes >= PIECE).then_some(bytes as f64 / took.as_secs_f64())
    }

    /// A chunk asked for at `asked` is here.
    pub fn arrived(&mut self, now: Instant, len: u64, asked: Option<Instant>) {
        self.hear(now);
        self.answered = self.answered.max(asked);
        self.benched = None;
        self.recent = Some((self.recent(now) + len as f64, now));
        self.bytes += len;
        let Some(since) = self.since else { return };
        let took = now.duration_since(since);
        if self.rate.is_some() && took < SAMPLE {
            return;
        }
        let measured = self.bytes as f64 / took.as_secs_f64().max(1e-3);
        self.rate = Some(self.rate.map_or(measured, |r| (r + measured) / 2.0));
        self.start(now);
    }

    fn recent(&self, now: Instant) -> f64 {
        self.recent.map_or(0.0, |(bytes, at)| {
            bytes * (-now.duration_since(at).as_secs_f64() / AHEAD).exp()
        })
    }

    /// Whether a path that owes us chunks has gone quiet for too long.
    fn is_silent(&self, now: Instant, chunk: u64) -> bool {
        let patience = match self.rate {
            Some(r) => Duration::from_secs_f64((4.0 * chunk as f64 / r).clamp(2.0, 60.0)),
            None => PATIENCE,
        };
        self.heard.is_some_and(|t| now.duration_since(t) > patience)
    }

    pub fn is_benched(&self, now: Instant) -> bool {
        self.benched.is_some_and(|t| t > now)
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
    pub recent: f64,
    /// Whoever's there can have what isn't asked for yet from someone else: ask
    /// for no more than what came lately, not for what a fast start promises.
    pub careful: bool,
}

impl Lane {
    pub fn new(sess: u64, speed: &Speed, now: Instant, chunks: usize, queued: u64) -> Self {
        Self {
            sess,
            rate: (speed.rate).or_else(|| speed.so_far(now).filter(|_| chunks > 0)),
            chunks,
            queued,
            benched: speed.is_benched(now),
            was_idle: chunks == 0,
            silent: chunks > 0 && speed.is_silent(now, queued / chunks as u64),
            recent: speed.recent(now),
            careful: false,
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
        self.rate.map(|r| seconds(self.queued + len, r))
    }

    fn has_room(&self, len: u64) -> bool {
        let ahead = self.finish(len).is_some_and(|t| t <= AHEAD)
            && (!self.careful || self.queued as f64 <= self.recent / CAREFUL);
        self.chunks < PROBE || self.chunks < super::MIN_SERVE_QUEUE && ahead
    }
}

/// Whether one of these careful paths has room for more than a few chunks: a
/// quarter of what's asked for ahead.
pub(super) fn have_room(lanes: &[Lane]) -> bool {
    lanes.iter().any(|l| {
        let few = l.chunks <= super::MIN_SERVE_QUEUE * 3 / 4;
        let little = l.queued as f64 <= l.recent / CAREFUL * 0.75;
        l.chunks < PROBE || l.rate.is_none() || few && little && l.has_room(0)
    })
}

/// How long this much takes at this many bytes per second.
fn seconds(bytes: u64, rate: f64) -> f64 {
    bytes as f64 / rate.max(1.0)
}

/// The path to ask for the next chunk of `len` bytes, with `left` bytes of
/// the transfer still to come. None: every path has enough to do. But if it's
/// the `first`, with nothing of the transfer on its way, that's no reason to
/// wait: the others may come slowly for their own limits, not for the path.
pub(super) fn pick(lanes: &[Lane], len: u64, left: u64, first: bool) -> Option<usize> {
    soonest(lanes, len, left).or_else(|| {
        let on = lanes
            .iter()
            .enumerate()
            .filter(|(_, l)| first && l.chunks < super::MIN_SERVE_QUEUE && usable(lanes, l));
        let speed = |l: &Lane| l.rate.unwrap_or_default();
        on.max_by(|a, b| speed(a.1).total_cmp(&speed(b.1)))
            .map(|(i, _)| i)
    })
}

/// With every path benched, any of them is better than none.
fn usable(lanes: &[Lane], lane: &Lane) -> bool {
    !lane.benched || lanes.iter().all(|l| l.benched)
}

/// Of the paths with room for more, the one that has it here first.
fn soonest(lanes: &[Lane], len: u64, left: u64) -> Option<usize> {
    let on = || lanes.iter().enumerate().filter(|(_, l)| usable(lanes, l));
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
    let end = seconds(left, on().filter_map(|(_, l)| l.rate).sum());
    on().filter(|(_, l)| l.has_room(len))
        .filter_map(|(i, l)| Some((i, l.rate?, l.finish(len)?)))
        .filter(|&(i, rate, finish)| i == fastest || (rate * WORTH >= top && finish <= end))
        .min_by(|a, b| a.2.total_cmp(&b.2))
        .map(|(i, ..)| i)
}

/// An idle path that would have a chunk of `len` bytes here in less than
/// half the time it still takes on path `on`, which was `asked` for it so long
/// ago, and may be `late` by now: then it takes as long again at least. A new
/// path may be a good one: it gets a few where that's long.
pub(super) fn rescuer(
    lanes: &[Lane],
    on: usize,
    len: u64,
    (asked, late): (Duration, bool),
) -> Option<usize> {
    let asked = asked.as_secs_f64();
    let (longer, wait) = match lanes[on].finish(0) {
        Some(t) if late => (t.max(asked), t.max(asked)),
        Some(t) => (t, t),
        None if asked > 1.0 => (asked, f64::INFINITY),
        None => return None,
    };
    let idle = lanes.iter().enumerate();
    idle.filter(|&(i, l)| i != on && !l.benched && l.has_room(len))
        .filter_map(|(i, l)| match l.finish(len) {
            Some(t) => (t * 2.0 < wait).then_some((i, t)),
            None => (AHEAD * 2.0 < longer).then_some((i, AHEAD)),
        })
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
            recent: 0.0,
            careful: false,
        }
    }

    /// Hand out chunks until every path has enough.
    fn hand_out(lanes: &mut [Lane], left: u64) -> Vec<usize> {
        while let Some(i) = pick(lanes, LEN, left, false) {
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
        // Where others have as much on its way as it should have, one that has
        // nothing yet still gets its first.
        for rate in [None, Some(1e3)] {
            let mut full = lane(rate);
            hand_out(std::slice::from_mut(&mut full), 1 << 30);
            assert_eq!(pick(&[full.clone()], LEN, LEN, false), None);
            assert_eq!(pick(&[full], LEN, LEN, true), Some(0));
        }
    }

    #[test]
    fn idle_paths_take_over_what_is_stuck() {
        let mut lanes = [lane(Some(500e3)), lane(Some(50e3))];
        lanes[1].add(LEN);
        assert_eq!(rescuer(&lanes, 1, LEN, (Duration::ZERO, false)), Some(0));
        assert_eq!(rescuer(&lanes, 0, LEN, (Duration::ZERO, false)), None);
        lanes[1].rate = None;
        assert_eq!(rescuer(&lanes, 1, LEN, (Duration::ZERO, false)), None);
        assert_eq!(
            rescuer(&lanes, 1, LEN, (Duration::from_secs(2), false)),
            Some(0)
        );
        // One that's new too, but not from one that's nearly done.
        lanes[0].rate = None;
        assert_eq!(
            rescuer(&lanes, 1, LEN, (Duration::from_secs(2), false)),
            None
        );
        assert_eq!(
            rescuer(&lanes, 1, LEN, (Duration::from_secs(9), false)),
            Some(0)
        );
        lanes[1].rate = Some(50e3);
        assert_eq!(
            rescuer(&lanes, 1, LEN, (Duration::from_secs(2), false)),
            None
        );
        lanes[1].rate = Some(5e3);
        assert_eq!(
            rescuer(&lanes, 1, LEN, (Duration::from_secs(2), false)),
            Some(0)
        );
        // What should have been there long ago isn't as near as it seemed.
        lanes = [lane(Some(500e3)), lane(Some(1e6))];
        lanes[1].add(LEN);
        let asked = |ms, late| (Duration::from_millis(ms), late);
        assert_eq!(rescuer(&lanes, 1, LEN, asked(900, true)), None);
        assert_eq!(rescuer(&lanes, 1, LEN, asked(1200, false)), None);
        assert_eq!(rescuer(&lanes, 1, LEN, asked(1200, true)), Some(0));
        lanes[1].rate = Some(5e3);
        lanes[0].rate = None;
        lanes[0].chunks = PROBE;
        assert_eq!(
            rescuer(&lanes, 1, LEN, (Duration::from_secs(2), false)),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn speed_is_measured_and_silence_noticed() {
        let mut s = Speed::default();
        s.asked(Instant::now());
        for _ in 0..20 {
            tokio::time::advance(Duration::from_millis(250)).await;
            s.arrived(Instant::now(), 25_000, None);
        }
        let rate = s.rate.unwrap();
        assert!((95e3..105e3).contains(&rate), "{rate}");
        assert!(!s.is_silent(Instant::now(), 25_000));
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(s.is_silent(Instant::now(), 25_000));
    }

    #[tokio::test(start_paused = true)]
    async fn pieces_show_a_chunk_is_coming() {
        let limit = Duration::from_secs(20);
        let received = Arc::<AtomicU64>::default();
        let mut s = Speed::new(received.clone());
        let asked = Instant::now();
        s.asked(asked);
        for _ in 0..30 {
            tokio::time::advance(Duration::from_secs(1)).await;
            received.fetch_add(6_000, Relaxed);
            s.look(Instant::now());
        }
        let now = Instant::now();
        assert!(s.is_coming(now, asked, limit) && !s.is_silent(now, 256_000));
        let lane = |s: &Speed, chunks| Lane::new(1, s, now, chunks, 256_000).rate;
        assert_eq!((lane(&s, 1), lane(&s, 0)), (Some(6_000.0), None));

        // What was asked for later came first: that request got lost.
        let mut overtaken = s;
        overtaken.arrived(now, 256_000, Some(asked + Duration::from_secs(1)));
        assert!(!overtaken.is_coming(now, asked, limit));

        // Pings don't count.
        let mut s = Speed::new(received.clone());
        s.asked(now);
        for _ in 0..20 {
            tokio::time::advance(Duration::from_secs(1)).await;
            received.fetch_add(20, Relaxed);
            s.look(Instant::now());
        }
        assert!(!s.is_coming(Instant::now(), now, limit));
        assert!(s.is_silent(Instant::now(), 256_000));
    }

    #[test]
    fn which_paths_to_add() {
        use Kind::*;
        let link = |remote: &str, via: Option<&str>| LinkInfo {
            transport: remote.split("://").next().unwrap().into(),
            remote: remote.into(),
            relayed: remote.starts_with("relay+"),
            via: via.map(Into::into),
        };
        let on = |name: &str| Interface {
            name: name.into(),
            index: None,
            ips: Vec::new(),
            metered: false,
        };
        let addresses: Vec<Address> = [
            "quic://192.168.1.5:7000",
            "relay+wss://one.example/peer",
            "relay+quic://key@one.example:7480/peer",
            "relay+wss://two.example:8443/peer",
        ]
        .map(|a| Address::new(a).unwrap())
        .into();
        let wants = |have: &[LinkInfo], interfaces: &[Interface]| {
            wanted(have, addresses.iter(), interfaces)
        };
        let through = |host: &str| Want::Through(format!("{host}.example"));
        let (eth, wifi) = (on("eth0"), on("wlan0"));
        let both = [eth.clone(), wifi.clone()];
        let ble = link("ble://peer/192", None);
        let direct = link("quic://192.168.1.5:7000", Some("eth0"));
        let relay = link("relay+wss://one.example/peer", Some("eth0"));

        // Every relay, a direct path and Bluetooth; one relay is had by
        // any of its addresses.
        let all = [Want::Any(Direct), through("one"), through("two")];
        assert_eq!(wants(std::slice::from_ref(&ble), &both), all);
        assert_eq!(
            wants(&[ble.clone(), relay.clone()], &both),
            [
                Want::Any(Direct),
                through("two"),
                Want::Over(Relayed, wifi.clone())
            ]
        );
        // With a direct path no relay is needed, but each network is used.
        let got = wants(&[direct.clone(), relay], &both);
        assert_eq!(got, [Want::Any(Nearby), Want::Over(Direct, wifi)]);
        let got = wants(&[direct, ble.clone()], &both[..1]);
        assert_eq!(got, []);
        let unknown = link("webrtc://one.example/peer", None);
        assert_eq!(wants(&[unknown, ble], &both[..1]), []);
        // Which addresses to try for one.
        let suit = |w: &Want| addresses.iter().filter(|a| w.suits(a)).count();
        assert_eq!(suit(&through("one")), 2);
        assert_eq!(suit(&Want::Over(Direct, eth)), 1);
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A path in any state there is: with any speed that can be measured, or
    /// none yet, and with any number of chunks on their way.
    fn any() -> Lane {
        let (rate, chunks): (f64, u16) = (kani::any(), kani::any());
        let recent: f64 = kani::any();
        kani::assume(rate.is_finite() && rate >= 0.0);
        kani::assume(recent.is_finite() && recent >= 0.0);
        Lane {
            sess: 0,
            rate: kani::any::<bool>().then_some(rate),
            chunks: chunks.into(),
            queued: kani::any::<u32>().into(),
            benched: kani::any(),
            silent: false,
            was_idle: chunks == 0,
            recent,
            careful: kani::any(),
        }
    }

    /// Of a chunk.
    fn length() -> u64 {
        let len: u32 = kani::any();
        kani::assume(len <= crate::manifest::MAX_CHUNK_SIZE);
        len.into()
    }

    /// Dividing is hard to prove things about. So these hold whatever comes
    /// of it.
    fn any_time(_: u64, _: f64) -> f64 {
        let time = kani::any();
        kani::assume(time >= 0.0);
        time
    }

    /// As long as something is missing, it's on its way or asked for now, if
    /// there's any path at all.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(seconds, any_time)]
    fn it_never_stands_still() {
        let (lanes, first) = ([any(), any(), any()], kani::any());
        let paths: usize = kani::any();
        kani::assume((1..=3).contains(&paths));
        let lanes = &lanes[..paths];
        // Whatever the others wait for, if none of this one is on its way.
        let most = if first {
            super::super::MIN_SERVE_QUEUE
        } else {
            1
        };
        kani::assume(lanes.iter().all(|l| l.chunks < most));
        assert!(pick(lanes, length(), kani::any(), first).is_some());
    }

    /// One that was given up on gets nothing while there's another, and
    /// nobody is asked for more than they answer.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(seconds, any_time)]
    fn it_asks_only_those_who_answer() {
        let lanes = [any(), any(), any()];
        let paths: usize = kani::any();
        kani::assume((1..=3).contains(&paths));
        let lanes = &lanes[..paths];
        if let Some(i) = pick(lanes, length(), kani::any(), kani::any()) {
            assert!(!lanes[i].benched || lanes.iter().all(|l| l.benched));
            assert!(lanes[i].chunks < super::super::MIN_SERVE_QUEUE);
        }
    }

    /// What's stuck goes to another path, and only to one that works and has
    /// nothing better to do.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(seconds, any_time)]
    fn what_is_stuck_goes_elsewhere() {
        let lanes = [any(), any(), any()];
        let on: usize = kani::any();
        kani::assume(on < 3);
        if let Some(i) = rescuer(&lanes, on, length(), (kani::any(), kani::any())) {
            assert!(i != on && !lanes[i].benched);
            assert!(lanes[i].chunks < super::super::MIN_SERVE_QUEUE);
        }
    }
}
