//! What a server owes the devices that use it, in every order they can ask.
//!
//! The server is a real [`Hub`]. Only the clock and the connections' ends are
//! the test's. [`Ideal`] is what should be true, as `docs/RENDEZVOUS.md`
//! says it, and doesn't ask how the server does it. [`explore`] does every
//! step in every state that can come of it, and compares all that anyone can
//! see, and what the server keeps, with the ideal.
//!
//! A message is handled in one piece while everything is locked, so an order
//! of messages is all there is to what happens at the same time. What takes
//! time (forwarding data) and full queues have tests of their own at the end.

use super::*;
use crate::quic::TungsteniteHubAdapter;
use fileshare_core::discovery::PeerRecord;
use std::{
    cell::Cell,
    collections::{hash_map::DefaultHasher, BTreeMap, BTreeSet, HashSet},
    fmt::Write as _,
    hash::{Hash, Hasher},
    sync::OnceLock,
};
use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

/// How much comes at once of mail in pieces.
const HALF: usize = 5;
/// 100 seconds before a new year (and month, and day) begins.
const START: u64 = 1_798_761_500;
thread_local!(static NOW: Cell<u64> = const { Cell::new(START) });

pub fn now_secs() -> u64 {
    NOW.get()
}

// ---------------------------------------------------------------------------
// Who and what there is
// ---------------------------------------------------------------------------

/// Devices.
const A: usize = 0;
const B: usize = 1;
const M: usize = 2;

const ONE: &str = "192.0.2.1:1000";
const SAME: &str = "192.0.2.1:2000";
const OTHER: &str = "[2001:db8:1:1::1]:1000";
const NEAR_OTHER: &str = "[2001:db8:1:1::2]:1000";
const THIRD: &str = "198.51.100.1:1000";
const UNKNOWN: &str = "0.0.0.0:0";

/// A pass that ends after a while, or never, or isn't good for anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Pass {
    No,
    Good,
    Short,
    /// Another device's.
    Stolen,
    /// Nobody asked this issuer.
    Forged,
}

const SHORT: u64 = 150;

/// What a device says about itself: how new it is, and until when it's true, by
/// its own clock, which may be wrong.
const RECORDS: [(usize, u64, u64); 5] = [
    (A, 5, 1000),
    (A, 7, 0),
    (A, 3, 9000),
    (B, 1, 1000),
    (M, 1, 1000),
];

struct Cast {
    ids: Vec<Identity>,
    issuer: Identity,
    records: Vec<Vec<u8>>,
    passes: BTreeMap<(usize, Pass), Vec<SignedRelayPass>>,
}

fn cast() -> &'static Cast {
    static CAST: OnceLock<Cast> = OnceLock::new();
    CAST.get_or_init(|| {
        let ids: Vec<_> = (1..=3).map(|n| Identity::from_seed([n; 32])).collect();
        let issuer = Identity::from_seed([9; 32]);
        let records = RECORDS.iter().map(|&(who, seq, lasts)| {
            let record = PeerRecord {
                peer: ids[who].peer_id(),
                seq,
                expires_at: START + lasts,
                name: None,
                handle: None,
                addresses: Vec::new(),
            };
            postcard::to_stdvec(&record.sign(&ids[who]).unwrap()).unwrap()
        });
        let records = records.collect();
        let pass = |by: &Identity, who: usize, lasts| {
            let (by_id, who) = (by.peer_id(), ids[who].peer_id());
            let mut body = crate::pass::RelayPassBody::new(by_id, who, START, 1);
            body.not_after = START + lasts;
            body.sign(by).unwrap()
        };
        let mut passes = BTreeMap::new();
        for who in [A, B, M] {
            let long = pass(&issuer, who, 100 * 86_400);
            let short = pass(&issuer, who, SHORT);
            let another = pass(&issuer, (who + 1) % 3, 100 * 86_400);
            let forged = pass(&ids[M], who, 100 * 86_400);
            passes.insert((who, Pass::No), vec![]);
            passes.insert((who, Pass::Good), vec![short.clone(), long]);
            passes.insert((who, Pass::Short), vec![short]);
            passes.insert((who, Pass::Stolen), vec![another]);
            passes.insert((who, Pass::Forged), vec![forged]);
        }
        Cast {
            ids,
            issuer,
            records,
            passes,
        }
    })
}

fn id_of(who: usize) -> PeerId {
    cast().ids[who].peer_id()
}

/// `line` is one of the connections a scenario has.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Wait(u64),
    Come(usize, Pass),
    Go(usize),
    /// It reads what it was sent until now.
    Read(usize),
    Show(usize, Pass),
    Signal(usize, usize),
    Open(usize, u32, usize),
    /// These name a channel by its place among those the connection has. One
    /// past the last is a number that means nothing.
    Accept(usize, usize),
    Close(usize, usize),
    Data(usize, usize, usize),
    Publish(usize, usize),
    Find(usize, usize),
    /// Codes are named by their place in [`Ideal::names`].
    Claim(usize, Option<usize>),
    Release(usize, usize),
    Guess(usize, usize),
    Put(usize, usize, usize, u64),
    /// Half of something with a number, from that byte on.
    Part(usize, usize, u64, usize),
    /// Of all items there are, whoever's they are.
    Get(usize, usize),
    Delete(usize, usize),
    /// The server ends and starts again.
    Restart,
}
use Step::*;

/// What a connection is told.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Told {
    Incoming(usize, u32),
    Ready(u32),
    Data(u32, Vec<u8>),
    Closed(u32),
    /// The same, and for any of these reasons.
    Cut(u32, Vec<String>),
    /// Any of these reasons is true.
    No(Vec<String>),
    Signal(usize, String),
    Records(Vec<usize>),
    Code(usize),
    Fine,
    Item(usize, Vec<u8>),
    Usage {
        may: bool,
        today: u64,
        this_month: u64,
    },
}

impl Told {
    fn channel(&self) -> Option<u32> {
        match self {
            Told::Incoming(_, n)
            | Told::Ready(n)
            | Told::Data(n, _)
            | Told::Cut(n, _)
            | Told::Closed(n) => Some(*n),
            _ => None,
        }
    }

    fn matches(&self, real: &Told) -> bool {
        match (self, real) {
            (Told::No(why), Told::No(real)) => real.iter().all(|r| why.contains(r)),
            (Told::Cut(n, why), Told::Cut(m, real)) => {
                n == m && real.iter().all(|r| why.contains(r))
            }
            _ => self == real,
        }
    }
}

fn no(why: &str) -> Told {
    Told::No(vec![why.into()])
}

// ---------------------------------------------------------------------------
// The ideal
// ---------------------------------------------------------------------------

/// Where one end of a channel is: the connection, and its number there.
type End = (usize, u32);

#[derive(Clone, Debug, PartialEq)]
struct Channel {
    /// The one that asked for it, and the one it's to.
    ends: [End; 2],
    accepted: bool,
}

#[derive(Clone, Debug, PartialEq)]
struct Mail {
    to: usize,
    from: usize,
    by: IpAddr,
    size: usize,
    until: u64,
    mid: String,
    /// What the sender calls it.
    nr: Option<u64>,
}

#[derive(Clone)]
struct Ideal {
    rules: &'static Scenario,
    now: u64,
    /// The connections there are, the newest last.
    here: Vec<usize>,
    /// What each device showed last.
    shown: BTreeMap<usize, Pass>,
    channels: Vec<Channel>,
    /// How much each device relayed, and when.
    relayed: Vec<(usize, u64, u64)>,
    /// By device: which one, and until when.
    records: BTreeMap<usize, (usize, u64, IpAddr)>,
    /// By code: the connection it leads to, and until when.
    codes: BTreeMap<usize, (usize, u64)>,
    names: Vec<String>,
    /// The server took a number for a code that had been one before. Whoever
    /// still tries that finds another device then, as it's meant to be.
    again: bool,
    /// By address: when it began to look for what isn't there, and how often.
    misses: BTreeMap<IpAddr, (u64, u32)>,
    mail: Vec<Mail>,
    /// Of what comes in pieces on a connection: for whom, its number, how much
    /// is here and how much there is, and until when it's kept.
    halves: BTreeMap<usize, (usize, u64, usize, usize, u64)>,
    /// What each connection is to read.
    told: BTreeMap<usize, Vec<Told>>,
}

impl Ideal {
    fn new(rules: &'static Scenario) -> Self {
        Self {
            rules,
            now: START,
            here: vec![],
            shown: BTreeMap::new(),
            channels: vec![],
            relayed: vec![],
            records: BTreeMap::new(),
            codes: BTreeMap::new(),
            names: CODES.map(String::from).into(),
            again: false,
            misses: BTreeMap::new(),
            mail: vec![],
            halves: BTreeMap::new(),
            told: BTreeMap::new(),
        }
    }

    fn who(&self, line: usize) -> usize {
        self.rules.lines[line].0
    }

    fn address(&self, line: usize) -> IpAddr {
        self.rules.lines[line].1.parse::<SocketAddr>().unwrap().ip()
    }

    /// Addresses that are the same one to the limits.
    fn from(&self, line: usize) -> IpAddr {
        match self.address(line) {
            IpAddr::V6(ip) => IpAddr::V6((u128::from(ip) >> 64 << 64).into()),
            ip => ip,
        }
    }

    fn lines_of(&self, who: usize) -> impl Iterator<Item = usize> + '_ {
        let here = self.here.iter().copied();
        here.filter(move |&line| self.who(line) == who)
    }

    fn tell(&mut self, line: usize, what: Told) {
        self.told.entry(line).or_default().push(what);
    }

    /// Whether the operator, or a pass from one it trusts, lets `who` relay
    /// now.
    fn may(&self, who: usize) -> bool {
        let own = self.rules.own(who);
        let until = match self.shown.get(&who) {
            Some(Pass::Good) => u64::MAX,
            Some(Pass::Short) => START + SHORT,
            _ => 0,
        };
        self.shown.contains_key(&who)
            && own.allow != Some(false)
            && own.bytes_per_sec != Some(0)
            && match self.rules.access {
                RelayAccess::Open => true,
                RelayAccess::Allowlist => own.allow == Some(true),
                RelayAccess::Pass => own.allow == Some(true) || self.now < until,
            }
    }

    /// "Frames each side sends are charged to that side if it is authorized,
    /// else to the other side."
    fn payer(&self, from: usize, to: usize) -> Option<usize> {
        let denied = [from, to].map(|who| self.rules.own(who).allow == Some(false));
        let may = [from, to].map(|who| self.may(who));
        let enough = match self.rules.require {
            RelayRequire::Either => may[0] || may[1],
            RelayRequire::Both => may[0] && may[1],
        };
        (enough && denied == [false; 2]).then_some(if may[0] { from } else { to })
    }

    /// What `who` relayed on this day and in this month.
    fn used(&self, who: usize) -> (u64, u64) {
        let new_year = START + 100;
        // The scenarios begin just before a year does, and end long before
        // the second month.
        let day = |t: u64| t / 86_400;
        let its = self.relayed.iter().filter(|r| r.0 == who);
        let today = its.clone().filter(|r| day(r.1) == day(self.now));
        let month = its.filter(|r| (r.1 >= new_year) == (self.now >= new_year));
        (today.map(|r| r.2).sum(), month.map(|r| r.2).sum())
    }

    fn over(&self, who: usize) -> bool {
        let (today, month) = self.used(who);
        let (day_max, month_max) = self.rules.quota;
        (day_max > 0 && today >= day_max) || (month_max > 0 && month >= month_max)
    }

    /// Whether nothing stands in the way of one more channel to that device. If
    /// all are taken, but one address has more of them than this one would, that
    /// one loses its first: with any number of keys nobody keeps others from it.
    fn room_at(&self, to: usize, line: usize) -> Result<Option<usize>, ()> {
        let to = (0..self.channels.len()).filter(|&n| self.who(self.channels[n].ends[1].0) == to);
        // Behind an address the server doesn't know may be anyone.
        let whose = |line: usize| {
            let unknown = self.address(line).is_unspecified();
            (self.from(line), unknown.then(|| self.who(line)))
        };
        let whose: Vec<_> = to
            .map(|n| (n, whose(self.channels[n].ends[0].0)))
            .chain([(usize::MAX, whose(line))])
            .collect();
        let has = |who| whose.iter().filter(|w| w.1 == who).count();
        let (last, there) = whose.split_last().unwrap();
        if there.len() < self.rules.channels {
            return Ok(None);
        }
        let most = there.iter().map(|w| has(w.1)).max().unwrap_or(0);
        let first = there.iter().find(|w| has(w.1) == most);
        first
            .filter(|_| most > has(last.1))
            .map(|w| Some(w.0))
            .ok_or(())
    }

    /// The channels a connection has, in the order it got them.
    fn ends_of(&self, line: usize) -> Vec<(usize, usize)> {
        let ends = |(n, c): (usize, &Channel)| {
            let at = c.ends.iter().position(|e| e.0 == line)?;
            Some((n, at))
        };
        self.channels.iter().enumerate().filter_map(ends).collect()
    }

    /// Everyone that has an end of it is told, but not who closed it.
    fn close(&mut self, n: usize, by: Option<usize>, why: Option<&str>) {
        for (line, number) in self.channels.remove(n).ends {
            if by != Some(line) {
                self.tell(
                    line,
                    match why {
                        Some(why) => Told::Cut(number, vec![why.into()]),
                        None => Told::Closed(number),
                    },
                );
            }
        }
    }

    /// What ends by itself.
    fn time(&mut self) {
        let now = self.now;
        self.records.retain(|_, r| r.1 > now);
        self.codes.retain(|_, c| c.1 > now);
        self.mail.retain(|m| m.until > now);
        let window = self.rules.config().nameplate_miss_window.as_secs();
        self.misses.retain(|_, m| now < m.0 + window);
    }

    /// Whether this step can be done at all.
    fn possible(&self, step: Step) -> bool {
        let line = match step {
            Wait(_) => return true,
            Restart => return self.rules.disk,
            Come(line, _) => return !self.here.contains(&line),
            Go(line) | Read(line) | Show(line, _) | Signal(line, _) => line,
            Open(line, number, _) => {
                // A client doesn't use a number again before it has read that
                // it's closed.
                let mut unread = self.told.get(&line).into_iter().flatten();
                return self.here.contains(&line) && unread.all(|t| t.channel() != Some(number));
            }
            Accept(line, n) | Close(line, n) | Data(line, n, _) => {
                return self.here.contains(&line) && n <= self.ends_of(line).len();
            }
            Publish(line, _) | Find(line, _) => line,
            Claim(line, None) => line,
            Claim(line, Some(n)) | Release(line, n) | Guess(line, n) => {
                return self.here.contains(&line) && n < self.names.len();
            }
            Put(line, ..) | Part(line, ..) => line,
            Get(line, n) | Delete(line, n) => {
                return self.here.contains(&line) && n <= self.mail.len();
            }
        };
        self.here.contains(&line)
    }

    /// What should come of a step. `real` says what's the server's to choose:
    /// numbers, codes and names of items.
    fn step(&mut self, step: Step, real: &Real) {
        let config = self.rules.config();
        match step {
            Wait(secs) => self.now += secs,
            // Only what others were told that it keeps is still there.
            Restart => {
                let mail = std::mem::take(&mut self.mail);
                *self = Self {
                    mail,
                    now: self.now,
                    names: std::mem::take(&mut self.names),
                    ..Self::new(self.rules)
                };
            }
            Come(line, pass) => {
                let who = self.who(line);
                if self.lines_of(who).count() < config.max_connections_per_peer {
                    self.here.push(line);
                    self.shown.insert(who, pass);
                }
            }
            Go(line) => {
                self.here.retain(|&l| l != line);
                self.told.remove(&line);
                self.halves.remove(&line);
                if self.lines_of(self.who(line)).next().is_none() {
                    self.shown.remove(&self.who(line));
                }
                self.codes.retain(|_, c| c.0 != line);
                while let Some(&(n, _)) = self.ends_of(line).first() {
                    self.close(n, Some(line), None);
                }
            }
            Read(_) => {}
            Show(line, pass) => {
                self.shown.insert(self.who(line), pass);
                let usage = self.usage(line);
                self.tell(line, usage);
            }
            Signal(line, to) => {
                let signal = Told::Signal(self.who(line), "{\"n\":1}".into());
                for to in self.lines_of(to).collect::<Vec<_>>() {
                    self.tell(to, signal.clone());
                }
            }
            Open(line, number, to) => self.open(line, number, to, real),
            Accept(line, n) => {
                let Some(&(n, at)) = self.ends_of(line).get(n) else {
                    return;
                };
                // Only the other one can accept it, and once.
                if at == 1 && !self.channels[n].accepted {
                    self.channels[n].accepted = true;
                    let (opener, number) = self.channels[n].ends[0];
                    self.tell(opener, Told::Ready(number));
                }
            }
            Close(line, n) => {
                if let Some(&(n, _)) = self.ends_of(line).get(n) {
                    self.close(n, Some(line), None);
                }
            }
            Data(line, n, len) => {
                let Some(&(n, at)) = self.ends_of(line).get(n) else {
                    return;
                };
                if !self.channels[n].accepted {
                    return;
                }
                let (to, number) = self.channels[n].ends[1 - at];
                match self.payer(self.who(line), self.who(to)) {
                    None => self.close(n, None, Some("relay_forbidden")),
                    Some(payer) if self.over(payer) => self.close(n, None, Some("relay_quota")),
                    Some(payer) => {
                        self.relayed.push((payer, self.now, len as u64));
                        self.tell(to, Told::Data(number, bytes(line, len)));
                    }
                }
            }
            Publish(line, record) => {
                let of = RECORDS[record].0;
                // Only what a device says about itself. That's true now,
                // whatever time it is there.
                if of != self.who(line) {
                    return self.tell(line, no("forbidden"));
                }
                let known = self.records.get(&of);
                let from = self.from(line);
                let its = self.records.values().filter(|r| r.2 == from).count();
                let max = config.max_total_records;
                let full = self.records.len() >= max || self.too_much(line, its + 1, max, 4);
                if known.is_none() && full {
                    return self.tell(line, no("store_full"));
                }
                let until = self.now + config.limits.record_ttl_secs;
                self.records.insert(of, (record, until, from));
            }
            Find(line, who) => {
                let found = self.records.get(&who).map(|r| r.0);
                self.tell(line, Told::Records(found.into_iter().collect()));
            }
            Claim(line, name) => {
                let held = self.codes.values().filter(|c| c.0 == line).count();
                let room = held < config.max_nameplates_per_conn;
                let holder = name.and_then(|name| self.codes.get(&name)).map(|c| c.0);
                if holder.is_some_and(|holder| self.who(holder) != self.who(line)) {
                    return self.tell(line, no("nameplate_taken"));
                }
                if holder != Some(line) && !room {
                    return self.tell(line, no("nameplate_limit"));
                }
                let name = name.unwrap_or_else(|| {
                    let new = real.new_code(&self.names).unwrap_or_else(|| {
                        self.again = true;
                        "000000".into()
                    });
                    assert!(new.len() == 6 && new.bytes().all(|b| b.is_ascii_digit()));
                    self.names.push(new);
                    self.names.len() - 1
                });
                let until = self.now + config.limits.nameplate_ttl_secs;
                self.codes.insert(name, (line, until));
                self.tell(line, Told::Code(name));
            }
            Release(line, name) => {
                if self.codes.get(&name).is_some_and(|c| c.0 == line) {
                    self.codes.remove(&name);
                }
            }
            Guess(line, name) => {
                let from = self.from(line);
                if self.cut_off(line) {
                    return self.tell(line, no("rate_limited"));
                }
                let found = self.behind(name);
                if found.is_none() {
                    self.misses.entry(from).or_insert((self.now, 0)).1 += 1;
                }
                self.tell(line, Told::Records(found.into_iter().collect()));
            }
            Put(line, to, size, lasts) => {
                self.halves.remove(&line);
                let mut why = self.no_room(line, to, size, None);
                if lasts == 0 {
                    why.push("invalid_ttl".into());
                }
                if !why.is_empty() {
                    return self.tell(line, Told::No(why));
                }
                let until = self.now + lasts.min(MAX_TTL_SECS);
                self.keep(line, to, size, until, None, real);
            }
            // It says what's wrong as soon as it can: no more is sent then.
            Part(line, to, nr, at) => {
                let half = self.halves.remove(&line);
                let (here, until) = match half {
                    _ if at == 0 => (0, self.now + 60),
                    Some((t, n, here, _, until)) if (t, n, here) == (to, nr, at) => (here, until),
                    _ => return self.tell(line, no("mailbox_piece")),
                };
                let whole = here + HALF == 2 * HALF;
                if at == 0 || whole {
                    let why = self.no_room(line, to, 2 * HALF, Some(nr));
                    if !why.is_empty() {
                        return self.tell(line, Told::No(why));
                    }
                }
                if !whole {
                    let half = (to, nr, here + HALF, 2 * HALF, until);
                    self.halves.insert(line, half);
                    return self.tell(line, Told::Fine);
                }
                let who = self.who(line);
                let old = |m: &Mail| (m.to, m.from, m.nr) == (to, who, Some(nr));
                self.mail.retain(|m| !old(m));
                self.keep(line, to, 2 * HALF, until, Some(nr), real);
            }
            Get(line, n) => {
                let it = self.mail.get(n).filter(|m| m.to == self.who(line));
                let it = it.map(|m| Told::Item(m.from, bytes(m.from, m.size)));
                self.tell(line, it.unwrap_or_else(|| no("not_found")));
            }
            Delete(line, n) => {
                let mine = self.mail.get(n).is_some_and(|m| m.to == self.who(line));
                if mine {
                    self.mail.remove(n);
                }
                self.tell(line, if mine { Told::Fine } else { no("not_found") });
            }
        }
        self.time();
    }

    /// Why this can't be left for someone, besides what has the same number.
    fn no_room(&self, line: usize, to: usize, size: usize, nr: Option<u64>) -> Vec<String> {
        let (config, from, who) = (self.rules.config(), self.from(line), self.who(line));
        let stays = |m: &&Mail| nr.is_none() || (m.to, m.from, m.nr) != (to, who, nr);
        let stay = || self.mail.iter().filter(stays);
        let cost = |size: usize| size + mail::ITEM_BYTES;
        let its = |m: &&Mail| m.by == from;
        let box_max = config.limits.mailbox_max_items;
        let in_box = stay().filter(|m| m.to == to);
        let all_max = config.max_total_mailbox_bytes;
        let all: usize = stay().map(|m| cost(m.size)).sum();
        let mine: usize = stay().filter(its).map(|m| cost(m.size)).sum();
        let mut why = Vec::new();
        let mut no = |when: bool, code: &str| {
            if when {
                why.push(code.to_string());
            }
        };
        no(size > config.limits.mailbox_max_bytes, "mailbox_too_large");
        let there = in_box.clone().count() + 1;
        let from_here = in_box.filter(its).count() + 1;
        no(there > box_max, "mailbox_full");
        no(self.too_much(line, from_here, box_max, 2), "mailbox_full");
        no(all + cost(size) > all_max, "mailbox_storage_full");
        no(
            self.too_much(line, mine + cost(size), all_max, 4),
            "mailbox_storage_full",
        );
        why
    }

    fn keep(
        &mut self,
        line: usize,
        to: usize,
        size: usize,
        until: u64,
        nr: Option<u64>,
        real: &Real,
    ) {
        let mail = Mail {
            to,
            from: self.who(line),
            by: self.from(line),
            size,
            until,
            mid: real.last_item(id_of(to)),
            nr,
        };
        self.mail.push(mail);
        self.tell(line, Told::Fine);
    }

    fn open(&mut self, line: usize, number: u32, to: usize, real: &Real) {
        let who = self.who(line);
        let numbers = self.ends_of(line).into_iter();
        let mut numbers = numbers.map(|(n, at)| self.channels[n].ends[at].1);
        if numbers.any(|n| n == number) {
            return self.tell(line, no("channel_in_use"));
        }
        let mut why = Vec::new();
        let mut no = |when: bool, code: &str| {
            if when {
                why.push(code.to_string());
            }
        };
        let channels = self.rules.channels;
        let total = self.rules.total_channels;
        let there = self.lines_of(to).last().filter(|_| to != who);
        no(number % 2 == 0, "invalid_channel");
        no(there.is_none(), "peer_offline");
        no(total > 0 && self.channels.len() >= total, "relay_limit");
        // What others open is no fault of its own.
        let its = self
            .channels
            .iter()
            .filter(|c| self.who(c.ends[0].0) == who);
        no(its.clone().count() >= channels, "relay_limit");
        let same = its.filter(|c| self.who(c.ends[1].0) == to);
        no(same.count() >= 4, "relay_limit");
        let room = self.room_at(to, line);
        no(room.is_err(), "relay_limit");
        match (self.payer(who, to), self.payer(to, who)) {
            (Some(a), Some(b)) => no(self.over(a) || self.over(b), "relay_quota"),
            _ => no(true, "relay_forbidden"),
        }
        let Some(there) = there.filter(|_| why.is_empty()) else {
            return self.tell(line, Told::Cut(number, why));
        };
        if let Ok(Some(n)) = room {
            self.close(n, None, Some("relay_limit"));
        }
        // Its number there is the server's to choose: one not in use.
        let new = real.last_number(there);
        let known = self.ends_of(there).into_iter();
        let known = known.map(|(n, at)| self.channels[n].ends[at].1);
        let mut told = self.told.get(&there).into_iter().flatten();
        assert!(new > 0 && new % 2 == 0, "{new}");
        assert!(known.into_iter().all(|n| n != new));
        assert!(told.all(|t| t.channel() != Some(new)), "{new} is used");
        self.channels.push(Channel {
            ends: [(line, number), (there, new)],
            accepted: false,
        });
        self.tell(there, Told::Incoming(who, new));
    }

    /// Whether an address has looked for too much that isn't there.
    fn cut_off(&self, line: usize) -> bool {
        let max = self.rules.config().nameplate_misses_per_ip;
        let misses = self.misses.get(&self.from(line));
        misses.is_some_and(|m| m.1 >= max) && !self.address(line).is_unspecified()
    }

    /// Whether `used` is more than one address may have of what's there for
    /// all: a quarter, or half. If the server knows the address.
    fn too_much(&self, line: usize, used: usize, max: usize, part: usize) -> bool {
        used > max.div_ceil(part) && !self.address(line).is_unspecified()
    }

    /// The record of the device that has a code.
    fn behind(&self, name: usize) -> Option<usize> {
        let holder = self.who(self.codes.get(&name)?.0);
        self.records.get(&holder).map(|r| r.0)
    }

    fn usage(&self, line: usize) -> Told {
        let who = self.who(line);
        let (today, this_month) = self.used(who);
        Told::Usage {
            may: self.may(who),
            today,
            this_month,
        }
    }

    /// Everything that decides what comes next, and nothing else. Numbers the
    /// server chose are only as old as they are to each other.
    fn digest(&self, left: String) -> u64 {
        let mut s = String::new();
        let ends = self.channels.iter().flat_map(|c| c.ends);
        let told = self.told.iter();
        let told = told.flat_map(|(line, all)| all.iter().map(|t| (*line, t.channel())));
        let told = told.filter_map(|(line, n)| Some((line, n?)));
        let numbers: BTreeSet<End> = ends.chain(told).collect();
        let place = |line: usize, n: u32| {
            if n % 2 == 1 {
                return n;
            }
            let its = numbers.iter().filter(|e| e.0 == line && e.1 % 2 == 0);
            2 * its.take_while(|e| e.1 < n).count() as u32 + 2
        };
        for c in &self.channels {
            let ends = c.ends.map(|e| (e.0, place(e.0, e.1)));
            let _ = write!(s, "{ends:?}{}", c.accepted);
        }
        for (line, told) in &self.told {
            for told in told {
                let mut told = told.clone();
                match &mut told {
                    Told::Incoming(_, n)
                    | Told::Ready(n)
                    | Told::Data(n, _)
                    | Told::Cut(n, _)
                    | Told::Closed(n) => *n = place(*line, *n),
                    _ => {}
                }
                let _ = write!(s, "{line}{told:?}");
            }
        }
        let used: Vec<_> = [A, B, M].map(|who| self.used(who)).into();
        let mail = self.mail.iter();
        let mail: Vec<_> = mail
            .map(|m| (m.to, m.from, m.by, m.size, m.until, m.nr))
            .collect();
        let _ = write!(
            s,
            "{left} {:?} {:?} {:?} {used:?} {:?} {:?} {:?} {:?} {mail:?} {:?}",
            self.now,
            self.here,
            self.shown,
            self.records,
            self.codes,
            self.names.len(),
            self.misses,
            self.halves,
        );
        let mut hash = DefaultHasher::new();
        s.hash(&mut hash);
        hash.finish()
    }
}

fn bytes(from: usize, len: usize) -> Vec<u8> {
    (0..len).map(|n| (from * 50 + n) as u8).collect()
}

// ---------------------------------------------------------------------------
// The real one
// ---------------------------------------------------------------------------

struct Line {
    id: u64,
    ctl: mpsc::Receiver<HubFrame>,
    data: mpsc::Receiver<HubFrame>,
    close: watch::Receiver<bool>,
}

struct Real {
    hub: Arc<Hub>,
    lines: BTreeMap<usize, Line>,
}

fn come(hub: &Hub, who: usize, addr: SocketAddr, pass: Pass) -> Option<Line> {
    let (ctl_tx, ctl) = mpsc::channel(OUTBOUND_CTL_CAP);
    let (data_tx, data) = mpsc::channel(OUTBOUND_DATA_CAP);
    let (close_tx, close) = watch::channel(false);
    let conn = ConnHandle {
        peer: id_of(who),
        addr,
        ctl_tx,
        data_tx,
        waiting: Arc::new(watch::channel(0).0),
        close_tx,
        next_even_chan: 2,
        half: None,
    };
    let id = hub.admit(conn, &cast().passes[&(who, pass)])?;
    Some(Line {
        id,
        ctl,
        data,
        close,
    })
}

impl Real {
    fn last_number(&self, line: usize) -> u32 {
        let st = self.hub.state.lock().unwrap();
        let newest = st.relays.iter().max_by_key(|(id, _)| **id).unwrap().1;
        assert_eq!(newest.target_conn, self.lines[&line].id);
        newest.target_chan
    }

    /// The code that isn't among those known, if there's one.
    fn new_code(&self, known: &[String]) -> Option<String> {
        let st = self.hub.state.lock().unwrap();
        let mut all = st.nameplates.keys();
        all.find(|n| !known.contains(n)).cloned()
    }

    fn last_item(&self, to: PeerId) -> String {
        let st = self.hub.state.lock().unwrap();
        st.mail.of(&to, 0).last().unwrap().mid.clone()
    }

    fn ask(&self, line: usize, who: usize, msg: ClientMsg) {
        self.hub
            .handle_client_msg(self.lines[&line].id, id_of(who), msg);
    }

    async fn step(&mut self, step: Step, ideal: &Ideal) {
        let number = |line, n| {
            let end = ideal.ends_of(line).get(n).copied();
            end.map_or(98, |(n, at): (usize, usize)| ideal.channels[n].ends[at].1)
        };
        let mid = |n: usize| ideal.mail.get(n).map_or("none".into(), |m| m.mid.clone());
        let (line, msg) = match step {
            Wait(secs) => {
                NOW.set(NOW.get() + secs);
                // As the server does now and then.
                return if secs % 2 == 1 {
                    self.hub.purge_expired()
                };
            }
            Restart => {
                self.lines.clear();
                let config = self.hub.config().clone();
                self.hub = Hub::new(Identity::from_seed([8; 32]), config);
                return;
            }
            Come(line, pass) => {
                let (who, addr) = ideal.rules.lines[line];
                if let Some(new) = come(&self.hub, who, addr.parse().unwrap(), pass) {
                    self.lines.insert(line, new);
                }
                return;
            }
            Go(line) => {
                let line = self.lines.remove(&line).unwrap();
                return self.hub.cleanup_conn(line.id);
            }
            Read(_) => return,
            Data(line, n, len) => {
                let frame = encode_relay_frame(number(line, n), &bytes(line, len)).unwrap();
                let at = self.lines.get_mut(&line).unwrap();
                let sent = self.hub.handle_binary_frame(at.id, &frame, &mut at.close);
                return sent.await;
            }
            Show(line, pass) => {
                let passes = cast().passes[&(ideal.who(line), pass)].clone();
                (line, ClientMsg::Present { id: 1, passes })
            }
            Signal(line, to) => {
                let (to, data) = (id_of(to), serde_json::json!({"n": 1}));
                (line, ClientMsg::Signal { to, data })
            }
            Open(line, chan, to) => (
                line,
                ClientMsg::RelayOpen {
                    to: id_of(to),
                    chan,
                },
            ),
            Accept(line, n) => (
                line,
                ClientMsg::RelayAccept {
                    chan: number(line, n),
                },
            ),
            Close(line, n) => (
                line,
                ClientMsg::RelayClose {
                    chan: number(line, n),
                },
            ),
            Publish(line, n) => {
                let record = B64Bytes(cast().records[n].clone());
                (line, ClientMsg::Publish { record })
            }
            Find(line, who) => (
                line,
                ClientMsg::Lookup {
                    id: 1,
                    peer: id_of(who),
                },
            ),
            Claim(line, name) => {
                let nameplate = name.map(|n| ideal.names[n].clone());
                (line, ClientMsg::ClaimNameplate { id: 1, nameplate })
            }
            Release(line, n) => {
                let nameplate = ideal.names[n].clone();
                (line, ClientMsg::ReleaseNameplate { nameplate })
            }
            Guess(line, n) => {
                let nameplate = ideal.names[n].clone();
                (line, ClientMsg::LookupNameplate { id: 1, nameplate })
            }
            Put(line, to, size, ttl) => {
                let blob = B64Bytes(bytes(ideal.who(line), size));
                let to = id_of(to);
                let msg = ClientMsg::MailboxPut {
                    id: 1,
                    to,
                    blob,
                    ttl,
                    piece: None,
                };
                (line, msg)
            }
            Part(line, to, nr, at) => {
                let len = 2 * HALF;
                let blob = &bytes(ideal.who(line), len)[at..at + HALF];
                let msg = ClientMsg::MailboxPut {
                    id: 1,
                    to: id_of(to),
                    blob: B64Bytes(blob.to_vec()),
                    ttl: 60,
                    piece: Some(Piece { nr, at, len }),
                };
                (line, msg)
            }
            Get(line, n) => {
                let (id, mid, at) = (1, mid(n), Some(0));
                (line, ClientMsg::MailboxGet { id, mid, at })
            }
            Delete(line, n) => (line, ClientMsg::MailboxDelete { id: 1, mid: mid(n) }),
        };
        self.ask(line, ideal.who(line), msg);
    }

    /// What a connection reads, in the order the server sends it.
    fn read(&mut self, line: usize, ideal: &Ideal) -> Vec<Told> {
        let line = self.lines.get_mut(&line).unwrap();
        assert!(!*line.close.borrow(), "it's closed");
        let mut all = Vec::new();
        while let Ok(frame) = line.ctl.try_recv() {
            all.push(said(frame, ideal));
        }
        while let Ok(frame) = line.data.try_recv() {
            all.push(said(frame, ideal));
        }
        all
    }
}

fn said(frame: HubFrame, ideal: &Ideal) -> Told {
    let text = match frame {
        HubFrame::Text(text) => text,
        HubFrame::Binary(frame) => {
            let (number, data) = decode_relay_frame(&frame).unwrap();
            return Told::Data(number, data.to_vec());
        }
        HubFrame::Ping => panic!("nobody asked for it"),
    };
    let who = |id: PeerId| [A, B, M].into_iter().find(|&w| id_of(w) == id).unwrap();
    let msg = ServerMsg::decode_json(&text, MAX_TEXT_FRAME_BYTES).unwrap();
    match msg {
        ServerMsg::RelayIncoming { from, chan } => Told::Incoming(who(from), chan),
        ServerMsg::RelayReady { chan } => Told::Ready(chan),
        ServerMsg::RelayClose { chan, code, .. } => match code {
            Some(code) => Told::Cut(chan, vec![code]),
            None => Told::Closed(chan),
        },
        ServerMsg::Error { code, .. } => Told::No(vec![code]),
        ServerMsg::Signal { from, data } => Told::Signal(who(from), data.to_string()),
        ServerMsg::Records { records, .. } => {
            let which = |r: B64Bytes| cast().records.iter().position(|w| *w == r.0).unwrap();
            Told::Records(records.into_iter().map(which).collect())
        }
        ServerMsg::Nameplate { nameplate, .. } => {
            Told::Code(ideal.names.iter().rposition(|n| *n == nameplate).unwrap())
        }
        ServerMsg::Ok { .. } => Told::Fine,
        ServerMsg::MailboxItem { from, blob, .. } => Told::Item(who(from), blob.0),
        ServerMsg::RelayUsage { usage, .. } => Told::Usage {
            may: usage.authorized,
            today: usage.day_bytes,
            this_month: usage.month_bytes,
        },
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Comparing them
// ---------------------------------------------------------------------------

/// What's about one channel comes in the right order, and so does the rest.
/// Between channels, and what's sent before other data, there's none.
fn same(ideal: &[Told], real: &[Told]) -> bool {
    let about = |all: &[Told], n| {
        let its = all.iter().filter(|t| t.channel() == n);
        its.cloned().collect::<Vec<_>>()
    };
    let mut numbers: BTreeSet<_> = ideal.iter().chain(real).map(Told::channel).collect();
    numbers.insert(None);
    numbers.into_iter().all(|n| {
        let (ideal, real) = (about(ideal, n), about(real, n));
        ideal.len() == real.len() && ideal.iter().zip(&real).all(|(i, r)| i.matches(r))
    })
}

/// Read what's sent, unless this one takes its time.
fn read(ideal: &mut Ideal, real: &mut Real, line: usize) -> Result<(), String> {
    let heard = real.read(line, ideal);
    let told = ideal.told.remove(&line).unwrap_or_default();
    if same(&told, &heard) {
        return Ok(());
    }
    Err(format!("{line} is told {heard:?}, not {told:?}"))
}

/// Compare what the server keeps with what it should, and return how much it
/// keeps that's of no use any more, but goes with time.
fn keeps(ideal: &Ideal, real: &Real) -> Result<String, String> {
    let st = real.hub.state.lock().unwrap();
    let now = ideal.now;
    let line_of = |id: u64| real.lines.iter().find(|(_, l)| l.id == id).map(|l| *l.0);
    let mut wrong = Vec::new();
    let mut check = |what: &str, ok: bool| {
        if !ok {
            wrong.push(what.to_string());
        }
    };
    let present: BTreeSet<PeerId> = ideal.here.iter().map(|&l| id_of(ideal.who(l))).collect();
    let mut here: Vec<_> = st.conns.keys().copied().collect();
    here.sort();
    let here: Vec<_> = here.into_iter().map(line_of).collect();
    check(
        "connections",
        here == ideal.here.iter().map(|&l| Some(l)).collect::<Vec<_>>(),
    );
    let of = |keys: Vec<PeerId>| keys.into_iter().collect::<BTreeSet<_>>() == present;
    check("devices", of(st.peer_conns.keys().copied().collect()));
    check("grants", of(st.grants.keys().copied().collect()));
    let there = |p: &PeerId| st.buckets.contains_key(p);
    check("rates", present.iter().all(there));

    let mut relays: Vec<_> = st.relays.iter().collect();
    relays.sort_by_key(|(id, _)| **id);
    let relays = relays.into_iter().map(|(_, r)| {
        let ends = [
            (line_of(r.opener_conn), r.opener_chan),
            (line_of(r.target_conn), r.target_chan),
        ];
        (ends, r.state == RelayState::Active)
    });
    let channels = ideal.channels.iter();
    let channels = channels.map(|c| (c.ends.map(|e| (Some(e.0), e.1)), c.accepted));
    check("channels", relays.eq(channels));
    check(
        "channel numbers",
        st.relay_index.len() == 2 * st.relays.len(),
    );

    let records = st.records.iter().filter(|(_, r)| r.expires_at > now);
    let records: BTreeMap<_, _> = records
        .map(|(p, r)| (*p, (r.wire.clone(), r.expires_at)))
        .collect();
    let should = ideal.records.iter();
    let should = should.map(|(&who, r)| (id_of(who), (cast().records[r.0].clone(), r.1)));
    check("records", records == should.collect());
    let codes = st.nameplates.iter().filter(|(_, s)| s.expires_at > now);
    let codes: BTreeMap<_, _> = codes
        .map(|(n, s)| (n.clone(), (line_of(s.conn_id), s.expires_at)))
        .collect();
    let should = ideal.codes.iter();
    let should = should.map(|(&n, c)| (ideal.names[n].clone(), (Some(c.0), c.1)));
    check("codes", codes == should.collect());

    let mail = st.mail.all();
    if let Some(dir) = st.mail.dir() {
        // It's made for the first of them.
        let files = std::fs::read_dir(dir).into_iter().flatten();
        let files = files.map(|f| f.unwrap());
        let files: BTreeSet<_> = files
            .map(|f| f.file_name().into_string().unwrap())
            .collect();
        // Those of what's gone by itself go a little later.
        let gone = st.mail.to_delete().iter();
        let gone = gone.map(|f| f.file_name().unwrap().to_str().unwrap().to_owned());
        let should = st.mail.all().map(|m| m.mid.clone()).chain(gone);
        check("files of mail", files == should.collect());
    }
    let halves = st.conns.iter().filter(|(_, c)| c.half.is_some());
    let halves: BTreeSet<_> = halves.map(|(id, _)| line_of(*id)).collect();
    let should = ideal.halves.keys().map(|line| Some(*line));
    check("mail that's coming", halves == should.collect());
    let mail = mail.filter(|m| m.expires > now);
    let mail: BTreeMap<_, _> = mail.map(|m| (m.mid.clone(), (m.expires, m.ip))).collect();
    let should = ideal.mail.iter().map(|m| (m.mid.clone(), (m.until, m.by)));
    check("mail", mail == should.collect());
    drop(check);
    if !wrong.is_empty() {
        return Err(format!("the server has other {wrong:?} than it should"));
    }
    Ok(rest(&st))
}

/// What else it knows that may decide what comes next. Whatever's added to it
/// has to be named here.
fn rest(st: &HubState) -> String {
    let HubState {
        // They're compared, or asked for after each step.
        conns: _,
        peer_conns: _,
        relay_index: _,
        usage: _,
        // The next numbers, only compared with each other, and what's told
        // to whoever runs it.
        next_conn_id: _,
        next_relay_id: _,
        relayed: _,
        refused: _,
        // Only when what's over goes. Whether it did is here.
        purged: _,
        // Of connections that aren't gone through here.
        open_sessions: _,
        sessions_per_ip: _,
        records,
        nameplates,
        // It's compared. What's over is as if it weren't there, and in so few
        // steps nobody leaves too many in a minute.
        mail: _,
        relays,
        buckets,
        grants,
        nameplate_misses,
        turn,
    } = st;
    let sorted = |mut all: Vec<String>| {
        all.sort();
        all
    };
    let unasked: BTreeMap<_, _> = relays.iter().map(|(id, r)| (id, r.unasked)).collect();
    let unasked: Vec<_> = unasked.into_values().collect();
    // They're never empty here: so much goes through at once.
    let rates = buckets.iter();
    let rates = rates.map(|(p, b)| format!("{p}{}", b.lock().unwrap().rate));
    let may = grants.iter().map(|(p, g)| format!("{p}{g:?}"));
    let logins = turn.iter();
    let logins = logins.map(|(p, u)| format!("{p}{:?}{}", u.grant, u.until));
    let missed = nameplate_misses.iter().map(|m| format!("{m:?}"));
    format!(
        "{} {} {unasked:?} {:?} {:?} {:?} {:?}",
        records.len(),
        nameplates.len(),
        sorted(rates.collect()),
        sorted(may.collect()),
        sorted(logins.collect()),
        sorted(missed.collect()),
    )
}

/// Ask everything there is to know. Nothing after this is as it was.
fn ask_all(ideal: &mut Ideal, real: &mut Real) -> Result<(), String> {
    for line in ideal.here.clone() {
        read(ideal, real, line)?;
    }
    for line in ideal.here.clone() {
        let who = ideal.who(line);
        let usage = ideal.usage(line);
        ideal.tell(line, usage);
        real.ask(line, who, ClientMsg::RelayUsage { id: 1 });
        for of in [A, B, M] {
            let found = ideal.records.get(&of).map(|r| r.0);
            ideal.tell(line, Told::Records(found.into_iter().collect()));
            let (id, peer) = (1, id_of(of));
            real.ask(line, who, ClientMsg::Lookup { id, peer });
        }
        for m in ideal.mail.clone() {
            let it = (m.to == who).then(|| Told::Item(m.from, bytes(m.from, m.size)));
            ideal.tell(line, it.unwrap_or_else(|| no("not_found")));
            let (id, mid, at) = (1, m.mid, None);
            real.ask(line, who, ClientMsg::MailboxGet { id, mid, at });
        }
        // Those that lead somewhere. The others count.
        for name in ideal.codes.keys().copied().collect::<Vec<_>>() {
            let Some(found) = ideal.behind(name).filter(|_| !ideal.cut_off(line)) else {
                continue;
            };
            ideal.tell(line, Told::Records(vec![found]));
            let (id, nameplate) = (1, ideal.names[name].clone());
            real.ask(line, who, ClientMsg::LookupNameplate { id, nameplate });
        }
        read(ideal, real, line)?;

        // A login for the other relay is for those that may, while they may,
        // and it asks this one.
        let may = ideal.may(who) && !ideal.over(who);
        let mut st = real.hub.state.lock().unwrap();
        let login = real.hub.turn_for(&mut st, &id_of(who), ideal.now);
        let short = ideal.shown[&who] == Pass::Short && ideal.rules.own(who).allow != Some(true);
        let until = if short && ideal.rules.access == RelayAccess::Pass {
            START + SHORT
        } else {
            u64::MAX
        };
        if login.len() != usize::from(may) || login.iter().any(|l| l.expires > until) {
            return Err(format!("{who}'s login is {login:?}"));
        }
        // What's listed is what's there.
        let id = 1;
        let msg = ClientMsg::MailboxList { id };
        drop(st);
        if may && !real.hub.carries(&id_of(who).to_string(), 0) {
            return Err(format!("nothing goes for {who}'s login"));
        }
        real.ask(line, who, msg);
        let frame = real.lines.get_mut(&line).unwrap().ctl.try_recv();
        let Ok(HubFrame::Text(text)) = frame else {
            return Err("no list".into());
        };
        let Ok(ServerMsg::Mailbox { items, .. }) = ServerMsg::decode_json(&text, usize::MAX) else {
            return Err(text);
        };
        let items: Vec<_> = items
            .into_iter()
            .map(|i| (i.mid, i.from, i.size, i.expires))
            .collect();
        let mine = ideal.mail.iter().filter(|m| m.to == who);
        let mine: Vec<_> = mine
            .map(|m| (m.mid.clone(), id_of(m.from), m.size, m.until))
            .collect();
        if items != mine {
            return Err(format!("{who} has {items:?}, not {mine:?}"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Going through all of it
// ---------------------------------------------------------------------------

/// Codes a scenario can name.
const CODES: [&str; 2] = ["111111", "222222"];
const RAM: &str = if cfg!(target_os = "linux") {
    "/dev/shm"
} else {
    "."
};

struct Scenario {
    name: &'static str,
    /// Whose connections there can be, and from where.
    lines: &'static [(usize, &'static str)],
    /// These read only when they're told to.
    slow: &'static [usize],
    access: RelayAccess,
    require: RelayRequire,
    /// What the operator says about one of them.
    own: &'static [(usize, Option<bool>, Option<u64>)],
    channels: usize,
    total_channels: usize,
    /// Per day and month.
    quota: (u64, u64),
    records: usize,
    mail: (usize, usize),
    /// Mail is on the disk.
    disk: bool,
    begin: &'static [Step],
    steps: &'static [Step],
}

const PLAIN: Scenario = Scenario {
    name: "",
    lines: &[],
    slow: &[],
    access: RelayAccess::Open,
    require: RelayRequire::Either,
    own: &[],
    channels: 8,
    total_channels: 0,
    quota: (0, 0),
    records: 100,
    mail: (32, 1 << 20),
    disk: false,
    begin: &[],
    steps: &[],
};

impl Scenario {
    fn own(&self, who: usize) -> PeerLimits {
        let own = self.own.iter().find(|o| o.0 == who);
        own.map_or_else(PeerLimits::default, |o| PeerLimits {
            allow: o.1,
            bytes_per_sec: o.2,
            ..Default::default()
        })
    }

    fn config(&self) -> HubConfig {
        let mut config = HubConfig {
            max_connections_per_peer: 2,
            max_total_records: self.records,
            max_total_mailbox_bytes: self.mail.1,
            max_nameplates_per_conn: 2,
            nameplate_misses_per_ip: 2,
            nameplate_miss_window: Duration::from_secs(300),
            turn: Some(TurnIssuer {
                secret: vec![1],
                urls: vec!["turn:x:1".into()],
                ttl: Duration::from_secs(3600),
            }),
            ..Default::default()
        };
        config.limits.relay_bytes_per_sec = 1 << 40;
        config.limits.relay_max_channels = self.channels;
        config.limits.record_ttl_secs = 1000;
        config.limits.mailbox_max_items = self.mail.0;
        config.limits.mailbox_max_bytes = 100;
        config.relay = RelayPolicy {
            access: self.access,
            require: self.require,
            trusted_issuers: vec![cast().issuer.peer_id()],
            max_total_channels: self.total_channels,
            daily_bytes_per_peer: self.quota.0,
            monthly_bytes_per_peer: self.quota.1,
            peers: self
                .own
                .iter()
                .map(|o| (id_of(o.0), self.own(o.0)))
                .collect(),
            ..Default::default()
        };
        config
    }
}

/// Do `path` and compare. Returns what should be there now, and a name for
/// this state.
async fn run(rules: &'static Scenario, path: &[Step]) -> Result<(Ideal, u64), String> {
    loop {
        if let Some(what) = once(rules, path).await.transpose() {
            return what;
        }
    }
}

/// Nothing if a number for a code came up twice, which is rare.
async fn once(rules: &'static Scenario, path: &[Step]) -> Result<Option<(Ideal, u64)>, String> {
    NOW.set(START);
    let mut ideal = Ideal::new(rules);
    let dir = rules.disk.then(|| tempfile::tempdir_in(RAM).unwrap());
    let mut config = rules.config();
    config.dir = dir.as_ref().map(|d| d.path().into());
    let mut real = Real {
        hub: Hub::new(Identity::from_seed([8; 32]), config),
        lines: BTreeMap::new(),
    };
    for &step in rules.begin.iter().chain(path) {
        real.step(step, &ideal).await;
        ideal.step(step, &real);
        if ideal.again {
            return Ok(None);
        }
        for line in ideal.here.clone() {
            if !rules.slow.contains(&line) || step == Read(line) {
                read(&mut ideal, &mut real, line)?;
            }
        }
    }
    let left = keeps(&ideal, &real)?;
    let state = ideal.digest(left);
    ask_all(&mut ideal.clone(), &mut real)?;
    Ok(Some((ideal, state)))
}

/// Everything that can happen in at most `depth` steps.
fn explore(rules: &'static Scenario, depth: usize) {
    let new = || {
        let mut all = tokio::runtime::Builder::new_current_thread();
        all.enable_all().build().unwrap()
    };
    let (ideal, state) = new().block_on(run(rules, &[])).unwrap();
    let seen = Mutex::new(HashSet::from([state]));
    let mut level = vec![(Vec::new(), ideal)];
    let mut transitions = 0;
    for _ in 0..depth {
        let next = Mutex::new(Vec::new());
        let at = std::sync::atomic::AtomicUsize::new(0);
        let done = std::sync::atomic::AtomicUsize::new(0);
        let relaxed = std::sync::atomic::Ordering::Relaxed;
        std::thread::scope(|s| {
            let threads = std::thread::available_parallelism().map_or(2, usize::from);
            for _ in 0..threads {
                s.spawn(|| {
                    let runtime = new();
                    while let Some((path, ideal)) = level.get(at.fetch_add(1, relaxed)) {
                        for &step in rules.steps.iter().filter(|s| ideal.possible(**s)) {
                            done.fetch_add(1, relaxed);
                            let mut path: Vec<Step> = path.clone();
                            path.push(step);
                            let what = match runtime.block_on(run(rules, &path)) {
                                Ok(what) => what,
                                Err(e) => {
                                    // The others needn't go on.
                                    at.store(usize::MAX / 2, relaxed);
                                    panic!("{}: after {path:?}: {e}", rules.name)
                                }
                            };
                            if seen.lock().unwrap().insert(what.1) {
                                next.lock().unwrap().push((path, what.0));
                            }
                        }
                    }
                });
            }
        });
        transitions += done.into_inner();
        level = next.into_inner().unwrap();
        if level.is_empty() {
            break;
        }
    }
    let (states, last) = (seen.lock().unwrap().len(), level.len());
    println!(
        "{}: {states} states, {transitions} steps, {last} not gone on from",
        rules.name
    );
}

/// Two devices with a third that wants to get between them. The first has two
/// connections, and the second doesn't always read.
const RELAY: Scenario = Scenario {
    name: "relay",
    lines: &[(A, ONE), (A, SAME), (B, OTHER), (M, THIRD)],
    slow: &[2],
    channels: 2,
    total_channels: 3,
    quota: (5, 8),
    begin: &[
        Come(0, Pass::No),
        Come(1, Pass::No),
        Come(2, Pass::No),
        Come(3, Pass::No),
    ],
    steps: &[
        Wait(100),
        Go(0),
        Come(0, Pass::No),
        Go(1),
        Come(1, Pass::No),
        Go(2),
        Come(2, Pass::No),
        Go(3),
        Open(0, 1, B),
        Open(0, 3, B),
        Open(0, 2, B),
        Open(0, 1, A),
        Open(1, 1, B),
        Open(2, 1, A),
        Open(3, 1, A),
        Open(3, 1, B),
        Accept(0, 0),
        Accept(1, 0),
        Accept(2, 0),
        Accept(2, 1),
        Accept(3, 0),
        Close(0, 0),
        Close(1, 0),
        Close(2, 0),
        Close(2, 1),
        Close(3, 0),
        Data(0, 0, 3),
        Data(1, 0, 2),
        Data(2, 0, 3),
        Data(2, 1, 1),
        Data(3, 0, 5),
        Read(2),
        Signal(0, B),
        Signal(3, A),
    ],
    ..PLAIN
};

/// The same with those that may relay, and those that may not (any more).
const PASSES: Scenario = Scenario {
    name: "passes",
    lines: &[(A, ONE), (A, SAME), (B, OTHER), (M, THIRD)],
    access: RelayAccess::Pass,
    total_channels: 2,
    quota: (5, 8),
    begin: &[Come(0, Pass::Good), Come(2, Pass::No), Come(3, Pass::No)],
    steps: &[
        Wait(100),
        Wait(50),
        Go(0),
        Come(0, Pass::Good),
        Come(1, Pass::No),
        Come(1, Pass::Short),
        Go(1),
        Show(0, Pass::No),
        Show(0, Pass::Good),
        Show(0, Pass::Short),
        Show(2, Pass::Good),
        Show(2, Pass::Short),
        Show(2, Pass::Stolen),
        Show(3, Pass::Forged),
        Show(3, Pass::Stolen),
        Show(3, Pass::Short),
        Open(0, 1, B),
        Open(0, 3, M),
        Open(2, 1, A),
        Open(3, 1, B),
        Accept(0, 0),
        Accept(1, 0),
        Accept(2, 0),
        Accept(3, 0),
        Close(2, 0),
        Data(0, 0, 3),
        Data(1, 0, 3),
        Data(2, 0, 2),
        Data(3, 0, 2),
    ],
    ..PLAIN
};

const BOTH: Scenario = Scenario {
    name: "both need one",
    require: RelayRequire::Both,
    ..PASSES
};

/// The operator says who may, and who may not with anyone. One of them has no
/// speed left to pay with.
const LISTED: Scenario = Scenario {
    name: "listed",
    access: RelayAccess::Allowlist,
    own: &[(A, Some(true), None), (M, Some(false), None)],
    ..PASSES
};

const DENIED: Scenario = Scenario {
    name: "denied",
    access: RelayAccess::Open,
    own: &[(B, None, Some(0)), (M, Some(false), None)],
    ..PASSES
};

/// What devices say about themselves, and codes that lead to them.
const FINDING: Scenario = Scenario {
    name: "finding",
    lines: &[(A, ONE), (A, OTHER), (B, SAME), (M, NEAR_OTHER)],
    begin: &[
        Come(0, Pass::No),
        Come(1, Pass::No),
        Come(2, Pass::No),
        Come(3, Pass::No),
    ],
    steps: &[
        Wait(51),
        Wait(300),
        Wait(601),
        Go(0),
        Come(0, Pass::No),
        Come(1, Pass::No),
        Go(1),
        Go(2),
        Publish(0, 0),
        Publish(0, 1),
        Publish(1, 2),
        Publish(2, 3),
        Publish(3, 4),
        Publish(3, 0),
        Find(3, A),
        Claim(0, None),
        Claim(0, Some(0)),
        Claim(0, Some(1)),
        Claim(1, Some(0)),
        Claim(2, Some(0)),
        Claim(3, Some(1)),
        Release(0, 0),
        Release(1, 0),
        Release(2, 0),
        Guess(0, 1),
        Guess(1, 1),
        Guess(2, 0),
        Guess(2, 2),
        Guess(3, 0),
        Guess(3, 1),
    ],
    ..PLAIN
};

/// Where there's hardly any room for them.
const CROWDED: Scenario = Scenario {
    name: "crowded",
    lines: &[(A, ONE), (B, SAME), (M, UNKNOWN), (B, THIRD)],
    records: 2,
    begin: &[
        Come(0, Pass::No),
        Come(1, Pass::No),
        Come(2, Pass::No),
        Come(3, Pass::No),
    ],
    steps: &[
        Wait(51),
        Wait(1000),
        Go(0),
        Publish(0, 0),
        Publish(0, 1),
        Publish(0, 2),
        Publish(1, 3),
        Publish(2, 4),
        Publish(3, 3),
        Guess(2, 0),
        Guess(0, 0),
        Guess(1, 0),
    ],
    ..PLAIN
};

const MAIL: Scenario = Scenario {
    name: "mail",
    lines: &[(A, ONE), (B, OTHER), (M, THIRD), (M, UNKNOWN), (M, ONE)],
    mail: (4, 1 << 20),
    disk: true,
    begin: &[
        Come(0, Pass::No),
        Come(1, Pass::No),
        Come(2, Pass::No),
        Come(3, Pass::No),
    ],
    steps: &[
        Wait(60),
        Wait(61),
        Go(0),
        Come(0, Pass::No),
        Go(1),
        Come(1, Pass::No),
        // One too many.
        Come(4, Pass::No),
        Put(0, B, 10, 60),
        Put(0, B, 0, 200),
        Put(0, B, 101, 60),
        Put(0, B, 1, 0),
        Put(1, B, 5, u64::MAX),
        Put(2, B, 20, 60),
        Put(2, A, 20, 100),
        Put(3, B, 7, 100),
        Part(0, B, 1, 0),
        Part(0, B, 1, HALF),
        Part(0, B, 2, HALF),
        Part(2, B, 1, 0),
        Part(2, B, 1, HALF),
        Get(0, 0),
        Get(1, 0),
        Get(1, 1),
        Get(2, 0),
        Delete(0, 0),
        Delete(1, 0),
        Delete(1, 1),
        Delete(2, 0),
        Delete(2, 1),
        Restart,
    ],
    ..PLAIN
};

const LITTLE_MAIL: Scenario = Scenario {
    name: "little room for mail",
    mail: (8, 4 * (10 + mail::ITEM_BYTES) + 1),
    disk: false,
    ..MAIL
};

/// Enough to notice most of what could be broken, on every run.
#[test]
fn in_short() {
    for all in [
        &RELAY,
        &PASSES,
        &BOTH,
        &LISTED,
        &DENIED,
        &FINDING,
        &CROWDED,
        &MAIL,
        &LITTLE_MAIL,
    ] {
        explore(all, 3);
    }
}

#[test]
#[ignore = "takes minutes: formal/check.sh server"]
fn relays() {
    explore(&RELAY, 6);
}

#[test]
#[ignore = "takes minutes: formal/check.sh server"]
fn passes() {
    for all in [&PASSES, &BOTH, &LISTED, &DENIED] {
        explore(all, 6);
    }
}

#[test]
#[ignore = "takes minutes: formal/check.sh server"]
fn finding() {
    explore(&FINDING, 5);
    explore(&CROWDED, 7);
}

#[test]
#[ignore = "takes minutes: formal/check.sh server"]
fn mail() {
    explore(&MAIL, 6);
    explore(&LITTLE_MAIL, 6);
}

// ---------------------------------------------------------------------------
// What takes time, and what doesn't fit
// ---------------------------------------------------------------------------

/// `A` and `B` with a channel between them.
async fn joined(config: HubConfig) -> (Arc<Hub>, Line, Line) {
    let hub = Hub::new(Identity::from_seed([8; 32]), config);
    let line = |who, addr: &str| come(&hub, who, addr.parse().unwrap(), Pass::No).unwrap();
    let (a, b) = (line(A, ONE), line(B, OTHER));
    let (to, chan) = (id_of(B), 1);
    hub.handle_client_msg(a.id, id_of(A), ClientMsg::RelayOpen { to, chan });
    hub.handle_client_msg(b.id, id_of(B), ClientMsg::RelayAccept { chan: 2 });
    (hub, a, b)
}

/// What's there to be read, by type.
fn unread(line: &mut Line) -> Vec<&'static str> {
    let mut all = Vec::new();
    while let Ok(frame) = line.ctl.try_recv().or_else(|_| line.data.try_recv()) {
        all.push(match frame {
            HubFrame::Binary(_) => "data",
            HubFrame::Ping => "ping",
            HubFrame::Text(text) => match ServerMsg::decode_json(&text, usize::MAX).unwrap() {
                ServerMsg::RelayIncoming { .. } => "incoming",
                ServerMsg::RelayReady { .. } => "ready",
                ServerMsg::RelayClose { .. } => "closed",
                ServerMsg::Signal { .. } => "signal",
                ServerMsg::Error { .. } => "error",
                ServerMsg::Records { .. } => "records",
                _ => "other",
            },
        });
    }
    all
}

/// What a TURN server relays for a login of this one counts as well, and ends
/// with what allowed it.
#[tokio::test]
async fn by_turn() {
    let mut config = HubConfig {
        turn: Some(TurnIssuer {
            secret: b"a secret of the two".into(),
            urls: vec!["turn:relay.example".into()],
            ttl: Duration::from_secs(3600),
        }),
        ..HubConfig::default()
    };
    config.relay.daily_bytes_per_peer = 100;
    let (hub, mut a, mut b) = joined(config).await;
    let logins = |who| hub.turn_for(&mut hub.state.lock().unwrap(), &id_of(who), now_secs());
    let carries = |who, bytes| hub.carries(&id_of(who).to_string(), bytes);
    assert_eq!([logins(A).len(), logins(B).len()], [1, 1]);
    assert!(carries(A, 60) && carries(A, 60));
    // That was too much. The other one has all of its own.
    assert!(!carries(A, 0) && !carries(A, 1) && logins(A).is_empty());
    assert!(carries(B, 60) && hub.carries("the operator's", 1000));
    let frame = encode_relay_frame(1, &[0; 10]).unwrap();
    hub.handle_binary_frame(a.id, &frame, &mut a.close).await;
    assert_eq!(unread(&mut a), ["ready", "closed"]);
    assert_eq!(unread(&mut b), ["incoming", "closed"]);
    // And one that may no longer relay at all can't there either.
    hub.state.lock().unwrap().set_grant(
        id_of(B),
        Grant {
            denied: true,
            ..hub.grant_for(&id_of(B), &[], now_secs())
        },
    );
    assert!(!carries(B, 1));
}

/// Logins outlive a restart, and so does what ended them.
#[tokio::test]
async fn by_turn_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = HubConfig {
        dir: Some(dir.path().into()),
        ..HubConfig::default()
    };
    config.relay.daily_bytes_per_peer = 100;
    let hub = Hub::new(Identity::generate(), config.clone());
    let carries = |hub: &Hub, who, bytes| hub.carries(&id_of(who).to_string(), bytes);
    assert!(carries(&hub, A, 120) && carries(&hub, B, 10));
    hub.save_usage();
    let again = Hub::new(Identity::generate(), config.clone());
    assert!(!carries(&again, A, 1) && carries(&again, B, 10));
    let ban = |of: &mut PeerLimits| of.allow = Some(false);
    ban(config.relay.peers.entry(id_of(B)).or_default());
    let again = Hub::new(Identity::generate(), config.clone());
    assert!(!carries(&again, B, 1) && carries(&again, M, 1));
    // Without its pass, which it shows when it's back, it's let through until then.
    config.relay.access = RelayAccess::Allowlist;
    assert!(!carries(
        &Hub::new(Identity::generate(), config.clone()),
        M,
        1
    ));
    config.relay.access = RelayAccess::Pass;
    assert!(carries(&Hub::new(Identity::generate(), config), M, 1));
}

/// Data that waits for its turn doesn't come after its channel is closed.
#[tokio::test(start_paused = true)]
async fn waiting() {
    let mut config = HubConfig::default();
    config.limits.relay_bytes_per_sec = 1000;
    let (hub, mut a, mut b) = joined(config).await;
    let frame = encode_relay_frame(1, &[0; 1000]).unwrap();
    hub.handle_binary_frame(a.id, &frame, &mut a.close).await;
    assert_eq!(unread(&mut b), ["incoming", "data"]);
    let start = tokio::time::Instant::now();
    hub.handle_binary_frame(a.id, &frame, &mut a.close).await;
    assert!(start.elapsed() > Duration::from_millis(900));
    assert_eq!(unread(&mut b), ["data"]);
    let close = async {
        tokio::task::yield_now().await;
        hub.handle_client_msg(b.id, id_of(B), ClientMsg::RelayClose { chan: 2 });
    };
    tokio::join!(hub.handle_binary_frame(a.id, &frame, &mut a.close), close);
    assert!(unread(&mut b).is_empty());
    assert_eq!(unread(&mut a), ["ready", "closed"]);
}

/// One that doesn't read its data loses the channel, but nothing it was sent
/// before, and is told.
#[tokio::test(start_paused = true)]
async fn not_reading() {
    let (hub, mut a, mut b) = joined(HubConfig::default()).await;
    let frame = encode_relay_frame(1, &[0; 10]).unwrap();
    for _ in 0..OUTBOUND_DATA_CAP {
        hub.handle_binary_frame(a.id, &frame, &mut a.close).await;
    }
    assert_eq!(unread(&mut a), ["ready"]);
    hub.handle_binary_frame(a.id, &frame, &mut a.close).await;
    assert_eq!(unread(&mut a), ["closed"]);
    let mut all = unread(&mut b);
    tokio::task::yield_now().await;
    all.extend(unread(&mut b));
    let mut should = vec!["incoming"];
    should.extend([["data"]; OUTBOUND_DATA_CAP].concat());
    should.push("closed");
    assert_eq!(all, should);
}

/// Nobody can keep a device from its answers by telling it too much, and no
/// answer is lost without the device noticing.
#[tokio::test]
async fn too_much_to_read() {
    let (hub, mut a, mut b) = joined(HubConfig::default()).await;
    unread(&mut a);
    let ask = |line: &Line, who, msg| hub.handle_client_msg(line.id, id_of(who), msg);
    let find = || ClientMsg::Lookup {
        id: 1,
        peer: id_of(A),
    };
    for _ in 0..2 * OUTBOUND_CTL_CAP {
        let (to, data) = (id_of(B), serde_json::json!(1));
        ask(&a, A, ClientMsg::Signal { to, data });
    }
    let (to, chan) = (id_of(B), 3);
    ask(&a, A, ClientMsg::RelayOpen { to, chan });
    assert_eq!(unread(&mut a), ["closed"]);
    for _ in 0..10 {
        ask(&b, B, find());
    }
    assert!(!*b.close.borrow());
    let all = unread(&mut b);
    assert_eq!(all.iter().filter(|m| **m == "records").count(), 10);
    ask(&a, A, ClientMsg::RelayOpen { to, chan });
    assert_eq!(unread(&mut b), ["incoming"]);

    for _ in 0..=OUTBOUND_CTL_CAP {
        ask(&b, B, find());
    }
    assert!(*b.close.borrow(), "it waits for an answer that never comes");
}

/// Numbers go round without meaning two things at once.
#[tokio::test]
async fn numbers() {
    let (hub, _a, b) = joined(HubConfig::default()).await;
    let mut st = hub.state.lock().unwrap();
    st.conns.get_mut(&b.id).unwrap().next_even_chan = u32::MAX - 1;
    let new: Vec<_> = (0..3).map(|_| st.alloc_even_chan(b.id)).collect();
    // 2 is in use.
    assert_eq!(new, [Some(u32::MAX - 1), Some(4), Some(6)]);
}

type Device = TungsteniteHubAdapter<tokio::io::DuplexStream>;

/// A real connection of `A`'s, and what serves it.
async fn connected(hub: &Arc<Hub>) -> (Device, tokio::task::JoinHandle<()>) {
    let (one, other) = tokio::io::duplex(1 << 16);
    let ws = WebSocketStream::from_raw_socket(one, Role::Server, None).await;
    let served = tokio::spawn({
        let hub = hub.clone();
        let addr = ONE.parse().unwrap();
        async move {
            let ws = TungsteniteHubAdapter::new(ws);
            hub.serve_stream(ws, addr, "x".into()).await;
        }
    });
    let ws = WebSocketStream::from_raw_socket(other, Role::Client, None).await;
    let mut device = TungsteniteHubAdapter::new(ws);
    let Some(Ok(HubFrame::Text(text))) = device.next().await else {
        panic!("no challenge");
    };
    let Ok(ServerMsg::Challenge { nonce, server, .. }) = ServerMsg::decode_json(&text, usize::MAX)
    else {
        panic!("{text}");
    };
    let input = key_login_signing_input(&nonce.0.try_into().unwrap(), &server);
    let auth = ClientMsg::Auth {
        peer: id_of(A),
        sig: B64Bytes(cast().ids[A].sign(&input).to_vec()),
        passes: vec![],
    };
    let auth = HubFrame::Text(auth.encode_json().unwrap());
    device.send(auth).await.unwrap();
    assert!(matches!(device.next().await, Some(Ok(HubFrame::Text(_)))));
    (device, served)
}

/// While the disk hangs, only mail waits for it.
#[tokio::test(start_paused = true)]
async fn a_disk_that_hangs() {
    let hub = Hub::new(Identity::from_seed([8; 32]), HubConfig::default());
    let (mut device, _served) = connected(&hub).await;
    let disk = hub.disk.clone().lock_owned().await;
    let (mid, at) = ("0".repeat(32), None);
    let get = ClientMsg::MailboxGet { id: 1, mid, at };
    for ask in [get, ClientMsg::RelayUsage { id: 2 }] {
        let ask = HubFrame::Text(ask.encode_json().unwrap());
        device.send(ask).await.unwrap();
    }
    let mut answer = async || loop {
        match device.next().await {
            Some(Ok(HubFrame::Text(text))) => break text,
            Some(Ok(HubFrame::Ping)) => device.send(HubFrame::Ping).await.unwrap(),
            other => panic!("{other:?}"),
        }
    };
    assert!(answer().await.contains("\"id\":2,"));
    drop(disk);
    assert!(answer().await.contains("\"id\":1,"));
}

/// One that asks for a lot and takes none of it doesn't make the server keep
/// it all, and is gone after a while. One that's just slow gets everything.
#[tokio::test(start_paused = true)]
async fn asking_without_reading() {
    for reads in [false, true] {
        let hub = Hub::new(Identity::from_seed([8; 32]), HubConfig::default());
        let (mut device, served) = connected(&hub).await;
        let large = hub.config().limits.mailbox_max_bytes;
        let blob = vec![0; large];
        hub.leave_mail(1, id_of(A), id_of(A), blob, 60, None)
            .unwrap();
        let mid = hub
            .state
            .lock()
            .unwrap()
            .mail
            .all()
            .next()
            .unwrap()
            .mid
            .clone();
        for id in 0..200 {
            let (mid, at) = (mid.clone(), None);
            let ask = ClientMsg::MailboxGet { id, mid, at };
            let ask = ask.encode_json().unwrap();
            device.send(HubFrame::Text(ask)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
        let waits = {
            let st = hub.state.lock().unwrap();
            let conn = st.conns.values().next().unwrap();
            let waits = *conn.waiting.borrow();
            waits
        };
        assert!(waits < 2 * MOST_WAITING + 2 * large, "{waits}");
        if reads {
            for id in 0..200 {
                let text = loop {
                    match device.next().await {
                        Some(Ok(HubFrame::Text(text))) => break text,
                        Some(Ok(HubFrame::Ping)) => device.send(HubFrame::Ping).await.unwrap(),
                        other => panic!("no answer to {id}: {other:?}"),
                    }
                };
                assert!(text.contains(&format!("\"id\":{id},")));
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            continue;
        }
        let start = tokio::time::Instant::now();
        served.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(300));
        assert!(hub.state.lock().unwrap().conns.is_empty());
    }
}

/// A device that's gone without a word is noticed, and one that has nothing
/// to say isn't taken for one.
#[tokio::test(start_paused = true)]
async fn gone() {
    for silent in [true, false] {
        let hub = Hub::new(Identity::from_seed([8; 32]), HubConfig::default());
        let (mut device, served) = connected(&hub).await;
        let hour = tokio::time::sleep(Duration::from_secs(3600));
        tokio::pin!(hour);
        if !silent {
            // As the client does, which notices the same about the server.
            loop {
                tokio::select! {
                    _ = &mut hour => break,
                    next = device.next() => match next {
                        Some(Ok(HubFrame::Ping)) => device.send(HubFrame::Ping).await.unwrap(),
                        other => panic!("{other:?}"),
                    }
                }
            }
            assert_eq!(hub.state.lock().unwrap().conns.len(), 1);
            continue;
        }
        let start = tokio::time::Instant::now();
        served.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(120));
        let st = hub.state.lock().unwrap();
        assert!(st.conns.is_empty() && st.open_sessions == 0 && st.sessions_per_ip.is_empty());
    }
}

/// A login is good at the server it was made for and at no other, whatever
/// whoever has it says: all that can be signed, shown to all kinds of servers.
#[test]
fn logins() {
    let hub = |seed, names: &[&str]| {
        let names = names.iter().map(|n| n.to_string()).collect();
        let config = HubConfig {
            names,
            ..Default::default()
        };
        Hub::new(Identity::from_seed([seed; 32]), config)
    };
    let hubs = [
        hub(7, &["one.example"]),
        hub(8, &["two.example"]),
        hub(9, &[]),
    ];
    let anywhere = hub(6, &["*"]);
    // How a device can get to a server, and which one that is.
    let ways = [
        ("one.example", Some(0)),
        ("One.Example:443", Some(0)),
        ("two.example:8443", Some(1)),
        ("192.0.2.9:7480", None),
        ("one.example.evil.example", None),
        ("evil.example/one.example", None),
        ("one.example@evil.example", None),
        ("", None),
    ];
    let (nonce, old) = ([1; 32], [2; 32]);
    let mut good = 0;
    for who in [A, M] {
        for signed in [nonce, old] {
            let by_name = ways.map(|(way, to)| (auth_signing_input(&signed, way), to, Some(way)));
            let by_key = [0, 1, 2].map(|n| {
                let input = key_login_signing_input(&signed, &hubs[n].server_id());
                (input, Some(n), None)
            });
            for (input, to, way) in by_name.into_iter().chain(by_key) {
                let sig = cast().ids[who].sign(&input);
                for (said, _) in ways {
                    let right = who == A && signed == nonce && way.is_none_or(|way| way == said);
                    for (n, hub) in hubs.iter().enumerate() {
                        let ok = hub.check_login(&nonce, said, &id_of(A), &sig);
                        assert_eq!(
                            ok.is_ok(),
                            right && to == Some(n),
                            "{who} meant {to:?} as {way:?}, shown to {n} as {said:?}: {ok:?}"
                        );
                        good += usize::from(ok.is_ok());
                    }
                }
            }
        }
    }
    // Three names, and each of three keys whatever it's called.
    assert_eq!(good, 3 + 3 * ways.len());

    // One that doesn't know its name can't tell, but still knows its key.
    let sig = cast().ids[A].sign(&auth_signing_input(&nonce, "evil.example"));
    let there = anywhere.check_login(&nonce, "evil.example", &id_of(A), &sig);
    assert!(there.is_ok());
    let sig = cast().ids[A].sign(&key_login_signing_input(&nonce, &hubs[0].server_id()));
    let there = anywhere.check_login(&nonce, "evil.example", &id_of(A), &sig);
    assert!(there.is_err());
}
