//! Several transfers at once between three devices, and anything their users can
//! do or that can go wrong, at any moment. In the end all that they said yes to
//! is there, once and as it was sent, and nothing is left over.
//!
//! Disks may take their time here, and so may a module that changes the chunks.

#[path = "../../tests/shares/net.rs"]
mod net;

use super::{
    change::{About, Changer, Changers, Does, Piece},
    *,
};
use crate::discovery::MemDiscovery;
use net::{noise, start, Device, Net, Plug};
use std::sync::atomic::Ordering::Relaxed;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % sides
    }

    fn one<T>(&mut self, mut of: Vec<T>) -> Option<T> {
        let n = self.roll(of.len().max(1));
        (!of.is_empty()).then(|| of.swap_remove(n))
    }
}

/// Makes each chunk a little longer, and may take its time for that.
struct Mask(u64);

const MASK: &str = "mask";

impl Mask {
    /// The same for the same chunk, so that it doesn't matter who's first.
    async fn turn(&self, piece: &Piece, data: &[u8]) -> Vec<u8> {
        let nth = piece.index + u64::from(piece.file);
        let takes = Duration::from_millis(self.0 * (nth % 4));
        tokio::time::sleep(takes).await;
        data.iter().map(|b| b ^ 7).collect()
    }
}

#[async_trait::async_trait]
impl Changer for Mask {
    fn name(&self) -> &str {
        MASK
    }
    fn does(&self) -> Does {
        Does {
            pack: true,
            ..Does::default()
        }
    }
    fn always(&self) -> bool {
        false
    }
    async fn begin(&self, about: &About) -> Result<bool> {
        Ok(about.theirs.is_some())
    }
    async fn pack(&self, piece: &Piece, data: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut data = self.turn(piece, data).await;
        data.push(1);
        Ok(Some(data))
    }
    async fn unpack(&self, piece: &Piece, data: &[u8]) -> Result<Vec<u8>> {
        Ok(self.turn(piece, &data[..data.len() - 1]).await)
    }
}

/// How one of them is.
#[derive(Clone, Copy, Debug)]
struct How {
    /// It sends in parts, of a few files each.
    parts: bool,
    /// It's an older version.
    old: bool,
    /// So long takes each thing that's done on its disk at most, in milliseconds,
    /// whatever else goes on. If it's not slow at all, that's in threads.
    disk: u64,
    /// The same for a module.
    module: u64,
}

struct Sent {
    id: TransferId,
    /// Who sends it, and who gets it.
    who: [usize; 2],
    files: Vec<PathBuf>,
    modules: Vec<String>,
    /// Its receiver said yes.
    taken: bool,
    /// Which of them aren't wanted.
    without: Vec<usize>,
    /// How many were given up on.
    lacks: u64,
    /// One of the two said no.
    no: bool,
}

/// What an app shows of a device, by the events it hears.
struct Screen {
    hears: broadcast::Receiver<Event>,
    shows: BTreeMap<TransferId, TransferSummary>,
}

impl Screen {
    fn new(node: &Node) -> Self {
        let hears = node.subscribe();
        let all = node.transfers().into_iter().map(|t| (t.id, t));
        Self {
            hears,
            shows: all.collect(),
        }
    }

    fn look(&mut self, node: &Node) {
        loop {
            match self.hears.try_recv() {
                Ok(Event::OfferReceived { transfer } | Event::TransferUpdated { transfer }) => {
                    let known = self.shows.get(&transfer.id);
                    if known.is_none_or(|t| t.as_of < transfer.as_of) {
                        self.shows.insert(transfer.id, transfer);
                    }
                }
                Ok(Event::Progress { id, bytes_done, .. }) => {
                    if let Some(t) = self.shows.get_mut(&id) {
                        t.bytes_done = bytes_done;
                    }
                }
                Ok(Event::FileCompleted { id, index, path }) => {
                    let t = self.shows.get_mut(&id);
                    let mut files = t.into_iter().flat_map(|t| &mut t.files);
                    if let Some(f) = files.find(|f| f.index == index) {
                        (f.complete, f.destination) = (true, Some(path));
                        f.bytes_done = f.size;
                    }
                }
                Ok(Event::TransferRemoved { id, .. }) => _ = self.shows.remove(&id),
                Ok(_) => (),
                Err(broadcast::error::TryRecvError::Lagged(_)) => *self = Self::new(node),
                Err(_) => break,
            }
        }
    }

    /// It's as it is, but for how far it has got if something `moves`.
    fn is_so(&mut self, node: &Node, moves: bool) {
        self.look(node);
        let what = |t: &TransferSummary| {
            let mut t = t.clone();
            (t.as_of, t.paths, t.preparing) = (0, Vec::new(), None);
            if moves {
                (t.bytes_done, t.files, t.short) = (0, Vec::new(), None);
                // Told within half a second.
                (t.stranger, t.checking_progress) = (false, None);
                t.parts.iter_mut().for_each(|p| p.done = 0);
            }
            format!("{t:#?}")
        };
        let shows = Vec::from_iter(self.shows.values().map(what));
        let is: BTreeMap<_, _> = node.transfers().iter().map(|t| (t.id, what(t))).collect();
        for (shown, is) in shows.iter().zip(is.values()) {
            let other = shown.lines().zip(is.lines()).find(|(a, b)| a != b);
            assert!(other.is_none(), "{other:?} (shown, and as it is) in {is}");
        }
        assert_eq!(shows.len(), is.len());
    }
}

struct World {
    dice: Dice,
    all: Vec<Device>,
    screens: Vec<Screen>,
    are: Vec<How>,
    disc: MemDiscovery,
    sent: Vec<Sent>,
    /// What happened, for whoever has to find out why.
    log: Vec<String>,
    started: Instant,
    dir: tempfile::TempDir,
}

const DEVICES: usize = 3;

/// The longest chunk.
const CHUNK: u64 = 16 << 10;

/// What's to be done on this device's disk waits, and may be done in another
/// order. What waits when FileShare ends isn't done.
fn takes_time(node: &Node, most: u64, mut dice: Dice) {
    *node.inner.apart.lock().unwrap() = Some(VecDeque::new());
    let node = node.clone();
    tokio::spawn(async move {
        while !node.is_shut_down() {
            let next = node.inner.apart.lock().unwrap();
            let next = { next }.as_mut().unwrap().pop_front();
            let Some((_, what)) = next else {
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            };
            let (node, takes) = (node.clone(), dice.roll(most as usize) as u64);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(takes)).await;
                if !node.is_shut_down() {
                    what(&node);
                }
            });
        }
    });
}

/// One of them starts, as it is.
async fn starts(d: (&Path, &Plug, [u8; 32]), disc: &MemDiscovery, how: How, dice: u64) -> Node {
    let modules = Changers::default();
    modules.add(Arc::new(Mask(how.module)));
    let tweak = |c: &mut NodeConfig| {
        c.reconnect_max = Duration::from_secs(5);
        if how.parts {
            c.part_list = 250;
        }
        if how.old {
            c.agent = OLD.into();
        }
    };
    let node = start(d, disc, tweak, Arc::new(modules)).await;
    if how.disk > 0 {
        takes_time(&node, how.disk, Dice(dice | 1));
    }
    node
}

/// Where a file is while it's away.
fn away(file: &Path) -> PathBuf {
    file.with_extension("away")
}

impl World {
    async fn new(seed: u64) -> Self {
        let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let dir = tempfile::tempdir().unwrap();
        let (net, disc) = (Net::default(), MemDiscovery::default());
        let mut all = Vec::new();
        let (parts, old) = (dice.roll(DEVICES), dice.roll(3 * DEVICES));
        let mut are = Vec::new();
        for n in 0..DEVICES {
            let how = How {
                parts: n == parts,
                old: n == old,
                disk: [0, 0, 30, 3_000][dice.roll(4)],
                module: [0, 20, 1_000][dice.roll(3)],
            };
            are.push(how);
            let name = format!("d{n}");
            let speed = [100_000, 500_000, 5_000_000][dice.roll(3)];
            let (dir, plug) = (dir.path().join(&name), Plug::new(&net, &name, speed));
            let seed = noise(32, (seed << 2 | n as u64) << 1).try_into().unwrap();
            let node = starts((&dir, &plug, seed), &disc, how, dice.0).await;
            all.push(Device {
                node,
                up: plug.mine(),
                plug,
                dir,
                seed,
            });
        }
        let log = are.iter().map(|how| format!("{how:?}")).collect();
        let world = Self {
            dice,
            screens: all.iter().map(|d| Screen::new(&d.node)).collect(),
            all,
            are,
            disc,
            sent: Vec::new(),
            log,
            started: Instant::now(),
            dir,
        };
        (0..DEVICES).for_each(|n| world.together(n));
        world
    }

    /// They've all agreed to pass on what they're sent together.
    fn together(&self, n: usize) {
        let all = self.all.iter().map(|d| d.node.peer_id());
        let node = &self.all[n].node;
        node.policy().set_groups(vec![all.collect()]);
        node.set_pause_on_metered(true);
        node.groups_changed();
    }

    fn note(&mut self, what: String) {
        let at = self.started.elapsed().as_secs_f64();
        self.log.push(format!("{at:.2} {what}"));
    }

    fn node(&self, n: usize) -> &Node {
        &self.all[n].node
    }

    /// Those that are so at one of their two devices.
    fn those(&self, are: impl Fn(&Sent, usize, &TransferSummary) -> bool) -> Vec<(usize, usize)> {
        let both = (0..self.sent.len()).flat_map(|i| [(i, 0), (i, 1)]);
        let so = |(i, side): &(usize, usize)| {
            let s = &self.sent[*i];
            let t = self.node(s.who[*side]).transfer(&s.id);
            t.is_some_and(|t| are(s, *side, &t))
        };
        both.filter(so).collect()
    }

    fn files(&mut self) -> Vec<PathBuf> {
        let nth = self.sent.len();
        let some = 1 + self.dice.roll(4);
        let mut files = Vec::new();
        for n in 0..some {
            let size = [0, 1, 16 << 10, 50_000, 300_000, 3_000_000][self.dice.roll(6)];
            // Now and then the same as before.
            let seed = self.dice.roll(5) as u64;
            let at = self.dir.path().join(format!("src/{nth}/{n}.bin"));
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, noise(size, seed)).unwrap();
            files.push(at);
        }
        files
    }

    async fn send(&mut self) {
        let (from, files) = (self.dice.roll(DEVICES), self.files());
        let others: Vec<_> = (0..DEVICES).filter(|n| *n != from).collect();
        let to = match self.dice.roll(3) {
            0 => others,
            n => vec![others[n - 1]],
        };
        let share = Share {
            id: TransferId::random(),
            with: to.iter().map(|n| self.node(*n).peer_id()).collect(),
        };
        let modules = match self.dice.roll(3) {
            0 => vec![MASK.to_string()],
            _ => Vec::new(),
        };
        for n in &to {
            let how = SendOptions {
                share: (to.len() > 1).then(|| share.clone()),
                modules: Some(modules.clone()),
                ..Default::default()
            };
            let whom = self.node(*n).peer_id();
            // It goes on while its files are looked at.
            let id = self.node(from).start_send(whom, files.clone(), how).await;
            let id = id.unwrap();
            let what = format!("{} files {modules:?}", files.len());
            self.note(format!("{from} sends {what} to {n}: {id}"));
            self.sent.push(Sent {
                id,
                who: [from, *n],
                files: files.clone(),
                modules: modules.clone(),
                taken: false,
                without: Vec::new(),
                lacks: 0,
                no: false,
            });
        }
    }

    fn screens_are_so(&mut self, moves: bool) {
        for (d, screen) in self.all.iter().zip(&mut self.screens) {
            screen.is_so(&d.node, moves);
        }
    }

    /// How many files its two devices say were given up on. Only in parts one
    /// that's away isn't waited for.
    fn look(&mut self, i: usize) {
        let s = &self.sent[i];
        let both = s.who.map(|n| self.node(n).transfer(&s.id));
        let said = both.iter().flatten().map(|t| t.missing_count()).max();
        let s = &mut self.sent[i];
        s.lacks = s.lacks.max(said.unwrap_or_default());
        let fine = s.lacks == 0 || s.no || self.are[s.who[0]].parts;
        assert!(fine, "{} files of {} are given up on", s.lacks, s.id);
    }

    /// Someone moves a file that's sent, or puts it back.
    fn move_one(&mut self) {
        let all = self.sent.iter().flat_map(|s| s.files.clone()).collect();
        let Some(file) = self.dice.one::<PathBuf>(all) else {
            return;
        };
        let to = away(&file);
        let gone = to.exists();
        self.note(format!("{} is there: {gone}", file.display()));
        match gone {
            true => std::fs::rename(to, file).unwrap(),
            false => std::fs::rename(file, to).unwrap(),
        }
    }

    async fn restart(&mut self, n: usize) {
        self.note(format!("{n} is started anew"));
        self.node(n).shutdown();
        let away = [10, 1_000, 30_000][self.dice.roll(3)];
        tokio::time::sleep(Duration::from_millis(away)).await;
        let (d, how) = (&self.all[n], self.are[n]);
        let node = starts((&d.dir, &d.plug, d.seed), &self.disc, how, self.dice.0).await;
        self.screens[n] = Screen::new(&node);
        self.all[n].node = node;
        self.together(n);
    }

    /// Something happens.
    async fn step(&mut self) {
        let any = self.dice.roll(DEVICES);
        let limit = [None, Some(20_000), Some(300_000)][self.dice.roll(3)];
        let limits = RateLimits {
            upload: limit,
            download: [None, limit][self.dice.roll(2)],
        };
        let open = |t: &TransferSummary| !t.status.is_terminal();
        match self.dice.roll(22) {
            0..=3 if self.sent.len() < 7 => self.send().await,
            0..=6 => {
                let asked = self.those(|_, _, t| t.status == Status::AwaitingDecision);
                let Some((i, _)) = self.dice.one(asked) else {
                    return;
                };
                let (id, to) = (self.sent[i].id, self.sent[i].who[1]);
                let no = self.dice.roll(6) == 0;
                self.note(format!(
                    "{to} says {} to {id}",
                    if no { "no" } else { "yes" }
                ));
                let t = self.node(to).transfer(&id).unwrap();
                let mut how = AcceptOptions::default();
                if t.parts.is_none() && t.files.len() > 1 && self.dice.roll(4) == 0 {
                    let not = self.dice.roll(t.files.len());
                    self.note(format!("but not to file {not}"));
                    self.sent[i].without = vec![not];
                    let some = (0..t.files.len()).filter(|n| *n != not);
                    how.files = Some(some.map(|n| n as u32).collect());
                }
                match no {
                    true => self.node(to).reject(id, "no").unwrap(),
                    false => self.node(to).accept(id, how).unwrap(),
                }
                self.sent[i].no |= no;
                self.sent[i].taken = !no;
            }
            7 | 8 => {
                let running = self.those(|_, _, t| open(t) && !t.paused_local);
                if let Some((i, side)) = self.dice.one(running) {
                    let (id, n) = (self.sent[i].id, self.sent[i].who[side]);
                    let done = self.node(n).pause(id);
                    self.note(format!("{n} pauses {id}: {done:?}"));
                }
            }
            9 | 10 => {
                // With a reason it's what's away: then it would go on without.
                let paused =
                    self.those(|_, _, t| open(t) && t.paused_local && t.paused_reason.is_none());
                if let Some((i, side)) = self.dice.one(paused) {
                    let (id, n) = (self.sent[i].id, self.sent[i].who[side]);
                    let done = self.node(n).resume(id);
                    self.note(format!("{n} resumes {id}: {done:?}"));
                }
            }
            11 if self.dice.roll(3) == 0 => {
                let running = self.those(|_, _, t| open(t));
                if let Some((i, side)) = self.dice.one(running) {
                    let (id, n) = (self.sent[i].id, self.sent[i].who[side]);
                    let done = self.node(n).cancel(id, "enough");
                    self.note(format!("{n} cancels {id}: {done:?}"));
                    self.sent[i].no |= done.is_ok();
                }
            }
            12 => {
                let ended = self.those(|_, _, t| !open(t));
                if let Some((i, side)) = self.dice.one(ended) {
                    let (id, n) = (self.sent[i].id, self.sent[i].who[side]);
                    self.look(i);
                    let done = self.node(n).remove(id);
                    self.note(format!("{n} takes {id} off the list: {done:?}"));
                }
            }
            13 => {
                let ended = self.those(|s, side, t| {
                    side == 0
                        && s.no
                        && matches!(t.status, Status::Cancelled { .. } | Status::Rejected { .. })
                });
                if let Some((i, _)) = self.dice.one(ended) {
                    let s = &self.sent[i];
                    let (who, files, modules) = (s.who, s.files.clone(), s.modules.clone());
                    let new = self.node(who[0]).try_again(self.sent[i].id).await;
                    self.note(format!(
                        "{} tries {} again: {new:?}",
                        who[0], self.sent[i].id
                    ));
                    if new.as_ref().is_ok_and(|new| *new == self.sent[i].id) {
                        // It wasn't offered yet.
                        self.sent[i].no = false;
                    } else if let Ok(id) = new {
                        self.sent.push(Sent {
                            id,
                            who,
                            files,
                            modules,
                            taken: false,
                            without: Vec::new(),
                            lacks: 0,
                            no: false,
                        });
                    }
                }
            }
            14 => {
                let here = !*self.all[any].up.here.borrow();
                self.note(format!("{any} is connected: {here}"));
                self.all[any].up.here.send_replace(here);
            }
            15 => self.restart(any).await,
            16 => {
                self.note(format!("{any}'s limits are {limits:?}"));
                self.node(any).set_rate_limits(limits);
            }
            17 => {
                let running = self.those(|_, _, t| open(t));
                if let Some((i, side)) = self.dice.one(running) {
                    let (id, n) = (self.sent[i].id, self.sent[i].who[side]);
                    self.note(format!("{n} limits {id} to {limit:?}"));
                    self.node(n).set_transfer_rate_limit(id, limit).unwrap();
                }
            }
            18 => {
                let other = self.node((any + 1) % DEVICES).peer_id();
                self.note(format!("{any} limits one device to {limits:?}"));
                self.node(any).set_peer_rate_limits(other, limits).unwrap();
            }
            19 | 20 => self.move_one(),
            _ => {
                let metered = !self.node(any).is_metered();
                self.note(format!("{any}'s network is metered: {metered}"));
                self.node(any).set_metered(metered);
            }
        }
    }

    /// From now on nothing is in the way but, for a minute, the limits. The users
    /// say yes to the rest.
    async fn rests(&mut self) {
        self.note("nothing is in the way any more but the limits".into());
        for file in self.sent.iter().flat_map(|s| &s.files) {
            if away(file).exists() {
                std::fs::rename(away(file), file).unwrap();
            }
        }
        for n in 0..DEVICES {
            self.all[n].up.here.send_replace(true);
            self.all[n].up.speed.store(5_000_000, Relaxed);
            self.node(n).set_metered(false);
            for t in self.node(n).transfers() {
                if !t.status.is_terminal() && t.paused_local && t.paused_reason.is_none() {
                    self.node(n).resume(t.id).unwrap();
                }
            }
        }
        let since = Instant::now();
        let limits = |n: usize| self.node(n).rate_limits().upload.unwrap_or(5_000_000);
        let limits: Vec<_> = (0..DEVICES).map(limits).collect();
        let sent = |w: &Self| Vec::from_iter(w.all.iter().map(|d| d.up.sent.load(Relaxed)));
        let (before, mut limited) = (sent(self), true);
        let (mut last, mut quiet, mut quietest) = (Vec::new(), since, Duration::ZERO);
        loop {
            if limited && since.elapsed() > Duration::from_secs(60) {
                limited = false;
                self.no_limits();
                for (n, (now, before)) in sent(self).iter().zip(&before).enumerate() {
                    // Some was on its way before, and not all it says is files.
                    let most = limits[n] * since.elapsed().as_secs() * 11 / 10 + 100_000;
                    let sent = now - before;
                    assert!(sent < most, "{n} sent {sent} bytes, not {most}");
                }
            }
            let mut open = Vec::new();
            for d in &self.all {
                for t in d.node.transfers() {
                    if t.status == Status::AwaitingDecision {
                        d.node.accept(t.id, AcceptOptions::default()).unwrap();
                        let mut all = self.sent.iter_mut();
                        all.find(|s| s.id == t.id).unwrap().taken = true;
                    }
                    if !t.status.is_terminal() {
                        open.push(t);
                    }
                }
            }
            if open.is_empty() {
                break;
            }
            // On a slow disk that takes long, but it never stands still.
            if since.elapsed() > Duration::from_secs(3600) {
                panic!("this never ends: {open:#?}");
            }
            let so = |t: &TransferSummary| {
                let preparing = t.preparing.as_ref().map(|p| p.bytes_done);
                (t.bytes_done, t.status.clone(), preparing)
            };
            let now = open.iter().map(so).collect();
            if now != last {
                (last, quiet) = (now, Instant::now());
            }
            quietest = quietest.max(quiet.elapsed());
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        self.no_limits();
        assert!(
            quietest < Duration::from_secs(25),
            "nothing for {quietest:?}"
        );
        let took = since.elapsed().as_secs_f64();
        self.note(format!("all is over after {took:.1} s"));
    }

    fn no_limits(&self) {
        let none = RateLimits::default();
        for d in &self.all {
            d.node.set_rate_limits(none);
            for other in self.all.iter().map(|d| d.node.peer_id()) {
                if other != d.node.peer_id() {
                    d.node.set_peer_rate_limits(other, none).unwrap();
                }
            }
            for t in d.node.transfers() {
                if !t.status.is_terminal() {
                    d.node.set_transfer_rate_limit(t.id, None).unwrap();
                }
            }
        }
    }

    /// What should be so then.
    async fn check(&mut self) {
        // What's left over is deleted from slow disks too.
        tokio::time::sleep(Duration::from_secs(60)).await;
        self.screens_are_so(false);
        (0..self.sent.len()).for_each(|i| self.look(i));
        for (i, side) in self.those(|s, _, _| !s.no) {
            let s = &self.sent[i];
            let t = self.node(s.who[side]).transfer(&s.id).unwrap();
            assert_eq!(t.status, Status::Completed, "{} at {}", s.id, s.who[side]);
        }
        for (n, d) in self.all.iter().enumerate() {
            // By where it should be: how many of the same.
            let mut there: HashMap<Vec<u8>, usize> = HashMap::new();
            for at in std::fs::read_dir(d.dir.join("got")).into_iter().flatten() {
                let at = at.unwrap().path();
                assert!(at.is_file(), "{n}: {} is left over", at.display());
                *there.entry(std::fs::read(&at).unwrap()).or_default() += 1;
            }
            let to = self.sent.iter().filter(|s| s.who[1] == n);
            let mut sent: HashMap<Vec<u8>, [usize; 2]> = HashMap::new();
            let mut least = 0;
            for s in to {
                for (nth, f) in s.files.iter().enumerate() {
                    let counts = sent.entry(std::fs::read(f).unwrap()).or_default();
                    // What nobody wanted isn't there, whatever happened.
                    if s.taken && !s.without.contains(&nth) {
                        counts[usize::from(s.no || s.lacks > 0)] += 1;
                    }
                }
                let lacks = s.lacks as usize + s.without.len();
                least += if s.no { 0 } else { s.files.len() - lacks };
            }
            let all: usize = there.values().sum();
            assert!(all >= least, "{n}: {all} files, not {least}");
            for (data, count) in &there {
                // Some of what was cancelled may have been there already.
                let most = sent.get(data).map_or(0, |[yes, no]| yes + no);
                assert!(
                    *count <= most,
                    "{n}: {count} of {} bytes, not {most}",
                    data.len()
                );
            }
            for (data, [yes, _]) in &sent {
                let count = there.get(data).copied().unwrap_or_default();
                assert!(
                    count >= *yes,
                    "{n}: {count} of {} bytes, not {yes}",
                    data.len()
                );
            }
        }
        // And nobody goes on talking about it.
        tokio::time::sleep(Duration::from_secs(120)).await;
        let sent = || {
            self.all
                .iter()
                .map(|d| d.up.sent.load(Relaxed))
                .sum::<u64>()
        };
        let before = sent();
        tokio::time::sleep(Duration::from_secs(120)).await;
        let more = sent() - before;
        assert!(more < 20_000, "{more} bytes after it was over");
    }
}

/// Says what happened if it went wrong.
struct Tell(u64, World);

impl Drop for Tell {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}\nFILESHARE_CHAOS_SEED={}", self.1.log.join("\n"), self.0);
        }
    }
}

/// `FILESHARE_CHAOS_SEED=n` for one of them, `FILESHARE_CHAOS_RUNS=n` for more.
#[tokio::test(start_paused = true)]
async fn whatever_happens_to_several_at_once() {
    let set = |var| std::env::var(var).ok().and_then(|n| n.parse::<u64>().ok());
    let seeds = match (set("FILESHARE_CHAOS_SEED"), set("FILESHARE_CHAOS_RUNS")) {
        (Some(one), None) => one..one + 1,
        (from, runs) => from.unwrap_or(1)..from.unwrap_or(1) + runs.unwrap_or(3),
    };
    for seed in seeds {
        let mut now = Tell(seed, World::new(seed).await);
        let world = &mut now.1;
        for _ in 0..60 {
            world.step().await;
            let pause = [0, 20, 300, 2_000][world.dice.roll(4)];
            tokio::time::sleep(Duration::from_millis(pause)).await;
            if pause > 0 {
                world.screens_are_so(true);
            }
            for d in &world.all {
                d.node.inner.st.lock().unwrap().is_sound(CHUNK);
            }
        }
        world.rests().await;
        world.check().await;
    }
}
