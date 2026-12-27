//! Three devices: one sends the same to the two others, who pass on to each
//! other what they have.
//!
//! As in [`super`], in every state they can get into. What should be so in the
//! end doesn't depend on how the others behave: whoever said yes, and didn't
//! change their mind, has everything as it was sent. Also if one of the others
//! lies about what they have, or sends something else. And if the sender is gone,
//! what one of them has gets to the other.

use super::*;
use crate::{manifest::Share, wire::Sharing};

/// The sender, and who gets it.
const S: usize = 0;
const A: usize = 1;
const B: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Act {
    /// The next message of one to another arrives.
    Hear(usize, usize),
    Join(usize, usize),
    Lose(usize, usize),
    /// What's done every now and then, right away, or after a long time.
    Tick,
    Wait,
    Accept(usize),
    Pause(usize),
    Resume(usize),
    Cancel(usize),
    Crash(usize),
    /// The sender goes, and never comes back.
    Gone,
    /// This user doesn't want to pass files on any more, or does again.
    Leave(usize),
    /// `B` says one of these to `A`: see [`Trio::lies`].
    Lie(usize),
}

/// How `B` behaves.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Is {
    Honest,
    /// It says what it likes besides what's right.
    Lying,
    /// It sends none of the chunks it's asked for, and doesn't say so.
    Mute,
}

/// What a set of these is about.
#[derive(Clone, Copy)]
struct How {
    is: Is,
    /// They're connected in the beginning, and have said yes.
    begun: bool,
    /// What one of these says to the other arrives at once: otherwise there
    /// are too many orders in which it can.
    fast: &'static [(usize, usize)],
}

/// What the sender hears, and all that's said between it and both.
const TO_SENDER: &[(usize, usize)] = &[(A, S), (B, S)];
const SENDER: &[(usize, usize)] = &[(A, S), (B, S), (S, A), (S, B)];

struct Trio {
    rt: tokio::runtime::Runtime,
    dir: PathBuf,
    all: [Device; 3],
    /// What the sender has saved in the beginning.
    first: Saved,
    /// The transfer to `A`, and to `B`.
    ids: [TransferId; 2],
    /// What both call it among each other.
    shared: TransferId,
    sizes: Vec<usize>,
    what: Vec<Act>,
    how: How,
    /// Who said yes, or has had enough.
    yes: [bool; 2],
    no: [bool; 2],
    /// Who has all of it, but not for the others any more: they started again,
    /// or it took too long.
    stopped: [bool; 2],
    left: [bool; 3],
    gone: bool,
    did: Vec<Act>,
}

/// Which of the connections of `who` leads to `other`.
fn link(who: usize, other: usize) -> usize {
    other - usize::from(other > who)
}

#[derive(Clone, Debug)]
struct Sees {
    /// What the sender knows of both transfers, and what both know of theirs.
    sent: [Option<View>; 2],
    own: [Option<View>; 2],
    got: [Got; 2],
    /// Chunks that are here.
    here: [usize; 2],
    lacks: bool,
    /// Someone keeps it for the others.
    keeps: [bool; 2],
    /// How much each has said to each that isn't there yet, if they're
    /// connected.
    said: [[Option<usize>; 3]; 3],
    shown: [Shows; 3],
    yes: [bool; 2],
    no: [bool; 2],
    stopped: [bool; 2],
    left: [bool; 3],
    gone: bool,
    files: usize,
    is: Is,
}

impl Trio {
    fn ids() -> [Identity; 3] {
        [1, 2, 3].map(|n| Identity::from_seed([n; 32]))
    }

    fn knows_others(who: usize) -> Saved {
        let mut saved = Saved::default();
        for (_, id) in (Self::ids().iter().enumerate()).filter(|(n, _)| *n != who) {
            saved.peers.extend(Saved::of(id).peers);
        }
        saved
    }

    /// Small chunks go together, or there'd be too many messages.
    const SENDS: Sends = Sends {
        parts: false,
        together: true,
        after: &[],
    };

    fn device(dir: &Path, who: usize, saved: Saved) -> Device {
        let name = ["from", "a", "b"][who];
        let d = Device::new(&Self::ids()[who], Self::SENDS, dir.join(name), saved);
        Self::agree(&d.node, true);
        d
    }

    fn agree(node: &Node, yes: bool) {
        let all = Self::ids().map(|id| id.peer_id());
        let groups = if yes {
            vec![HashSet::from(all)]
        } else {
            Vec::new()
        };
        node.inner.policy.set_groups(groups);
        node.groups_changed();
    }

    fn files(dir: &Path, sizes: &[usize]) -> Vec<PathBuf> {
        std::fs::create_dir_all(dir.join("from")).unwrap();
        let paths = (0..sizes.len()).map(|f| dir.join(format!("from/{f}")));
        let paths: Vec<_> = paths.collect();
        for (f, path) in paths.iter().enumerate() {
            put(path, content(f, sizes[f]));
        }
        paths
    }

    /// What the sender knows once it's sent them, and what the transfers are
    /// called, also among those who get them.
    fn sent(dir: &Path, sizes: &[usize]) -> (Saved, [TransferId; 2], TransferId) {
        let rt = ahead();
        let _in = rt.enter();
        let paths = Self::files(dir, sizes);
        let from = Self::device(dir, S, Self::knows_others(S));
        let [_, a, b] = Self::ids().map(|id| id.peer_id());
        let ids = [a, b].map(|to| {
            let how = SendOptions {
                share: Some(Share {
                    id: TransferId([9; 16]),
                    with: vec![a, b],
                }),
                ..Default::default()
            };
            rt.block_on(from.node.send(to, paths.clone(), how)).unwrap()
        });
        let saved = from.store.0.lock().unwrap().clone();
        let st = from.node.inner.st.lock().unwrap();
        let [a, b] = ids.map(|id| st.transfers[&id].manifest.shared().unwrap());
        assert_eq!(a, b);
        (saved, ids, a)
    }

    fn new(
        dir: PathBuf,
        (mut first, ids, shared): (Saved, [TransferId; 2], TransferId),
        (sizes, how): (&[usize], How),
        what: &[Act],
    ) -> Self {
        let rt = ahead();
        let paths = Self::files(&dir, sizes);
        for (rec, _) in first.transfers.values_mut() {
            rec.as_mut().unwrap().sources = paths.clone();
        }
        let all = {
            let _in = rt.enter();
            let saved = [first.clone(), Self::knows_others(A), Self::knows_others(B)];
            let mut saved = saved.into_iter().enumerate();
            std::array::from_fn(|_| {
                let (who, saved) = saved.next().unwrap();
                Self::device(&dir, who, saved)
            })
        };
        let mut new = Self {
            rt,
            dir,
            all,
            first,
            ids,
            shared,
            sizes: sizes.to_vec(),
            what: what.to_vec(),
            how,
            yes: [false; 2],
            no: [false; 2],
            stopped: [false; 2],
            left: [false; 3],
            gone: false,
            did: Vec::new(),
        };
        new.restart();
        new
    }

    fn join(&mut self, a: usize, b: usize) {
        let ids = Self::ids().map(|id| id.peer_id());
        self.all[a].join(link(a, b), ids[b]);
        self.all[b].join(link(b, a), ids[a]);
        for (from, to) in [(a, b), (b, a)] {
            let hello = self.all[from].node.hello();
            let to = &self.all[to];
            let end = to.ends[link(to.which(), from)].as_ref().unwrap();
            to.node.on_msg(&end.ctx, hello).unwrap();
        }
    }

    fn lose(&mut self, a: usize, b: usize) {
        self.all[a].lose(link(a, b));
        self.all[b].lose(link(b, a));
    }

    /// It dies, and loses all that isn't saved.
    fn ends(&mut self, who: usize) {
        for other in (0..3).filter(|o| *o != who) {
            self.lose(who, other);
        }
        let runtime = start_over(&mut self.rt);
        let _in = runtime.enter();
        let d = &mut self.all[who];
        let doing = d.node.inner.apart.lock().unwrap().replace(VecDeque::new());
        drop(doing);
    }

    /// Which chunks a device has of what it's sent.
    fn here(&self, n: usize) -> usize {
        self.all[A + n].here().len()
    }

    /// All that `B` can say to `A` that may not be so.
    fn lies(&self) -> Vec<Msg> {
        let id = self.shared;
        // More than there are.
        let ranges = vec![ChunkRange {
            start: 0,
            count: u32::MAX,
        }];
        let wrong = |n: usize| vec![7u8; n];
        let len = self.sizes[0].min(manifest::MIN_CHUNK_SIZE as usize);
        let shares = |what| Msg::Shares { id, what };
        let first = OneOf {
            file: 0,
            index: 0,
            len: len as u32,
        };
        vec![
            shares(Sharing::Has {
                ranges: ranges.clone(),
            }),
            shares(Sharing::Asked { ranges }),
            Msg::Shares {
                id: shares::greeting(&id, &self.all[B].id.peer_id(), &self.all[A].id.peer_id()),
                what: Sharing::Here { new: true },
            },
            shares(Sharing::Gone),
            // Only the sender says that.
            shares(Sharing::Turn {
                nth: 0,
                of: 0,
                near: Vec::new(),
            }),
            Msg::Several {
                id,
                chunks: vec![first],
                zstd: false,
                data: wrong(len),
            },
            Msg::FileFailed {
                id,
                file: 0,
                reason: "lost".into(),
            },
            Msg::ChunkMap {
                id,
                file: 0,
                start: 0,
                chunks: vec![(len as u32, manifest::chunk_hash(&wrong(len)))],
            },
        ]
    }
}

impl Device {
    fn which(&self) -> usize {
        let me = self.id.peer_id();
        Trio::ids()
            .iter()
            .position(|id| id.peer_id() == me)
            .unwrap()
    }
}

impl Goes for Trio {
    type Step = Act;
    type Seen = Sees;

    fn restart(&mut self) {
        (0..3).for_each(|n| self.ends(n));
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        for (n, dir) in [(A, "a"), (B, "b")] {
            let _ = std::fs::remove_dir_all(self.dir.join(dir));
            self.all[n] = Self::device(&self.dir, n, Self::knows_others(n));
        }
        self.all[S] = Self::device(&self.dir, S, self.first.clone());
        (self.yes, self.no, self.stopped) = Default::default();
        (self.left, self.gone) = Default::default();
        self.did.clear();
        if self.how.begun {
            for act in [Act::Join(S, A), Act::Join(S, B), Act::Join(A, B)] {
                self.act(act);
            }
            for (n, id) in [(A, 0), (B, 1)] {
                while self.said(S, n) > Some(0) && self.view(n, id).is_none() {
                    self.act(Act::Hear(S, n));
                }
                self.act(Act::Accept(n));
            }
        }
        self.did.clear();
    }

    fn act(&mut self, act: Act) -> bool {
        self.did.push(act);
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        let id = |n: usize| self.ids[n - A];
        match act {
            Act::Hear(from, to) => {
                let end = self.all[from].ends[link(from, to)].as_mut().unwrap();
                let m = end.said.pop_front().unwrap();
                self.hear(from, to, m, false);
            }
            Act::Join(a, b) => self.join(a, b),
            Act::Lose(a, b) => self.lose(a, b),
            Act::Tick | Act::Wait => {
                if act == Act::Wait {
                    // Nobody keeps still for so long after something happened, or
                    // while something doesn't come.
                    self.everyone_ticks();
                    self.rt.block_on(tokio::time::advance(LONG));
                    self.everyone_ticks();
                    // More than half as long as it's kept for the others.
                    self.rt.block_on(tokio::time::advance(12 * LONG));
                }
                let busy = self.said(A, B) != Some(0) || self.said(B, A) != Some(0);
                let kept = self.keeps();
                self.everyone_ticks();
                // What takes a day to arrive may be too late.
                let kept = kept.iter().zip(self.keeps());
                let over = kept.map(|(before, now)| busy && *before && !now);
                for (n, over) in over.enumerate() {
                    self.stopped[n] |= over;
                }
            }
            Act::Accept(n) => {
                self.yes[n - A] = true;
                let how = AcceptOptions::default();
                self.all[n].node.accept(id(n), how).unwrap();
            }
            Act::Pause(n) => self.all[n].node.pause(id(n)).unwrap(),
            Act::Resume(n) => self.all[n].node.resume(id(n)).unwrap(),
            Act::Cancel(n) => {
                self.no[n - A] = true;
                self.all[n].node.cancel(id(n), "enough").unwrap();
            }
            Act::Crash(n) => {
                if n != S {
                    let done = |v: &View| v.status == Status::Completed;
                    self.stopped[n - A] |= self.view(n, n - A).as_ref().is_some_and(done);
                }
                self.ends(n);
                let runtime = self.rt.handle().clone();
                let _in = runtime.enter();
                let d = &mut self.all[n];
                d.node = Device::start(&d.id, d.sends, &d.dir, &d.store);
                Self::agree(&d.node, !self.left[n]);
                d.node.recheck(None);
                d.app = App::open(&d.node);
            }
            Act::Gone => {
                self.gone = true;
                self.lose(S, A);
                self.lose(S, B);
            }
            Act::Leave(n) => {
                self.left[n] ^= true;
                Self::agree(&self.all[n].node, !self.left[n]);
            }
            Act::Lie(n) => {
                let m = self.lies().swap_remove(n);
                // Or it'd be about nothing.
                let st = self.all[A].node.inner.st.lock().unwrap();
                let knows = st.transfers.shared(&self.shared).next().is_some();
                assert!(knows, "after {:?}", self.did);
                drop(st);
                self.hear(B, A, m, true);
            }
        }
        // It may be a new one.
        let runtime = self.rt.handle().clone();
        let _in = runtime.enter();
        for d in &mut self.all[usize::from(self.gone)..] {
            d.settle();
            d.tidy();
        }
        if self.how.is == Is::Mute {
            let end = self.all[B].ends[link(B, A)].iter_mut();
            end.for_each(|e| e.said.retain(|m| !matches!(m, Msg::Several { .. })));
        }
        false
    }

    fn state(&self) -> String {
        let _in = self.rt.enter();
        let mut out = String::new();
        for (n, d) in self.all.iter().enumerate() {
            let ids = if n == S {
                &self.ids[..]
            } else {
                &self.ids[n - A..=n - A]
            };
            if n == S && self.gone {
                out += "gone\n";
                continue;
            }
            for id in ids {
                out += &d.state(id);
            }
            let st = d.node.inner.st.lock().unwrap();
            for k in st.keeps.values() {
                out += &k.words();
            }
            out += &format!(" gave {}", st.gave.len());
            drop(st);
            for (e, end) in d.ends.iter().enumerate() {
                let said = end.iter().flat_map(|e| &e.said).map(|m| {
                    let ids = self.ids.map(|id| id.to_string());
                    brief(&self.shared, m)
                        .replace(&ids[0], "a")
                        .replace(&ids[1], "b")
                });
                out += &format!("\n{e} {} {:?}", end.is_some(), said.collect::<Vec<_>>());
            }
            out += &format!("{}\n", disk::state(&d.dir));
        }
        out += &format!(
            "{:?} {:?} {:?} {:?}",
            self.yes, self.no, self.stopped, self.left
        );
        same(&out.replace(&*self.dir.to_string_lossy(), ""))
    }

    fn seen(&self) -> Sees {
        let _in = self.rt.enter();
        Sees {
            sent: [0, 1].map(|n| self.view(S, n).filter(|_| !self.gone)),
            own: [0, 1].map(|n| self.view(A + n, n)),
            got: [A, B].map(|n| self.all[n].got(&self.sizes, false)),
            here: [0, 1].map(|n| self.here(n)),
            lacks: [0, 1].iter().any(|n| self.all[A + n].lacks(&self.ids[*n])),
            keeps: self.keeps(),
            said: std::array::from_fn(|a| std::array::from_fn(|b| self.said(a, b))),
            shown: std::array::from_fn(|n| {
                let d = &self.all[n];
                match n == S && self.gone {
                    true => Shows::Right,
                    false => d.app.compare(&d.node).0,
                }
            }),
            yes: self.yes,
            no: self.no,
            stopped: self.stopped,
            left: self.left,
            gone: self.gone,
            files: self.sizes.len(),
            is: self.how.is,
        }
    }

    fn possible(&self) -> Vec<Act> {
        let s = self.seen();
        for &(a, b) in self.how.fast {
            if s.said[a][b] > Some(0) {
                return vec![Act::Hear(a, b)];
            }
        }
        let mut out = Vec::new();
        for (a, b) in [(S, A), (S, B), (A, B)] {
            let there = a != S || !self.gone;
            match (s.said[a][b], s.said[b][a]) {
                (Some(ab), Some(ba)) => {
                    out.extend((ab > 0).then_some(Act::Hear(a, b)));
                    out.extend((ba > 0).then_some(Act::Hear(b, a)));
                    let lose = Act::Lose(a, b);
                    out.extend(self.what.contains(&lose).then_some(lose));
                }
                _ => out.extend(there.then_some(Act::Join(a, b))),
            }
        }
        if s.said.iter().flatten().any(|n| *n > Some(ON_THE_WAY)) {
            return out;
        }
        out.extend([Act::Tick, Act::Wait]);
        let own = |n: usize| s.own[n - A].as_ref();
        let going = |v: &View| !v.status.is_terminal();
        out.extend(self.what.iter().copied().filter(|act| match *act {
            Act::Accept(n) => own(n).is_some_and(|v| v.status == Status::AwaitingDecision),
            Act::Pause(n) => own(n).is_some_and(|v| going(v) && !v.paused),
            Act::Resume(n) => own(n).is_some_and(|v| going(v) && v.paused),
            Act::Cancel(n) => own(n).is_some_and(going),
            Act::Crash(S) | Act::Gone => !self.gone,
            Act::Crash(_) => true,
            Act::Leave(n) => n != S || !self.gone,
            Act::Lie(_) => s.said[B][A].is_some(),
            _ => false,
        }));
        out
    }

    fn alone(s: &Sees) -> Vec<Act> {
        let mut out = Vec::new();
        for (a, b) in [(S, A), (S, B), (A, B)] {
            for (a, b) in [(a, b), (b, a)] {
                if s.said[a][b] > Some(0) {
                    return vec![Act::Hear(a, b)];
                }
            }
            if s.said[a][b].is_none() && (a != S || !s.gone) {
                return vec![Act::Join(a, b)];
            }
        }
        out.extend([Act::Tick, Act::Wait]);
        out
    }

    fn itself(act: Act) -> Option<Itself> {
        match act {
            Act::Hear(..) | Act::Join(..) | Act::Tick => Some(Itself::AnyTime),
            Act::Wait => Some(Itself::AtLast),
            _ => None,
        }
    }

    fn always(s: &Sees) -> std::result::Result<(), &'static str> {
        let is = |b: bool, what| if b { Ok(()) } else { Err(what) };
        is(
            !s.shown.contains(&Shows::Wrong),
            "an app shows something that isn't so",
        )?;
        is(!s.lacks, "a chunk counts as here that isn't")?;
        for n in 0..2 {
            is(!s.got[n].wrong, "something came that wasn't sent")?;
            is(s.yes[n] || s.got[n].files == 0, "files came without a yes")?;
            let done = |v: &Option<View>| v.as_ref().is_some_and(|v| v.status == Status::Completed);
            let all = s.got[n].files == s.files;
            is(all || !done(&s.own[n]), "completed without all files")?;
            is(
                all || !done(&s.sent[n]),
                "the sender takes it for completed",
            )?;
            let failed = |v: &Option<View>| {
                v.as_ref()
                    .is_some_and(|v| v.failed > 0 || matches!(v.status, Status::Failed { .. }))
            };
            is(
                !failed(&s.own[n]) && !failed(&s.sent[n]),
                "given up on for no reason",
            )?;
        }
        Ok(())
    }

    fn at_rest(s: &Sees) -> std::result::Result<(), &'static str> {
        let is = |b: bool, what| if b { Ok(()) } else { Err(what) };
        let done = |v: &Option<View>| v.as_ref().is_some_and(|v| v.status == Status::Completed);
        let paused = |v: &Option<View>| v.as_ref().is_some_and(|v| v.paused);
        let wants = [0, 1].map(|n| s.yes[n] && !s.no[n] && !paused(&s.own[n]));
        for n in (0..2).filter(|n| wants[*n]) {
            if !s.gone {
                is(done(&s.own[n]), "someone waits for ever")?;
                is(done(&s.sent[n]), "the sender doesn't know that it's there")?;
            }
        }
        if !s.gone && wants == [true; 2] {
            is(
                s.keeps == [false; 2],
                "it's kept for the others for nothing",
            )?;
        }
        let both = wants == [true; 2] && s.left == [false; 3] && s.stopped == [false; 2];
        if s.gone && both && s.is == Is::Honest {
            is(
                s.here[0] == s.here[1],
                "one doesn't have what the other one has",
            )?;
        }
        is(
            s.shown == [Shows::Right; 3],
            "an app shows what isn't so any more",
        )
    }
}

impl Trio {
    fn everyone_ticks(&mut self) {
        for d in &mut self.all[usize::from(self.gone)..] {
            d.node.tick();
            d.settle();
        }
    }

    fn said(&self, a: usize, b: usize) -> Option<usize> {
        if a == b {
            return None;
        }
        self.all[a].ends[link(a, b)].as_ref().map(|e| e.said.len())
    }

    /// Who has something for the others only.
    fn keeps(&self) -> [bool; 2] {
        [A, B].map(|n| !self.all[n].node.inner.st.lock().unwrap().keeps.is_empty())
    }

    fn view(&self, who: usize, id: usize) -> Option<View> {
        self.all[who].view(&self.ids[id])
    }

    fn hear(&mut self, from: usize, to: usize, m: Msg, lies: bool) {
        let there = &self.all[to];
        let end = there.ends[link(to, from)].as_ref().unwrap();
        let heard = there.node.on_msg(&end.ctx, m);
        if heard.is_err() {
            assert!(lies || self.how.is == Is::Lying, "after {:?}", self.did);
            self.lose(from, to);
        }
    }
}

fn explore(sizes: &[usize], how: How, what: &[Act]) {
    static NTH: AtomicU64 = AtomicU64::new(0);
    let nth = NTH.fetch_add(1, Ordering::Relaxed).to_string();
    if std::env::var("IDEAL_ONLY").is_ok_and(|only| only != nth) {
        return;
    }
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let first = Trio::sent(&tmp.path().join("first"), sizes);
    let new = |n: usize| {
        let dir = tmp.path().join(n.to_string());
        Trio::new(dir, first.clone(), (sizes, how), what)
    };
    go_everywhere(new, |all| {
        for how in what {
            let done = |p: &Place<Trio>| p.then.iter().any(|(s, _)| s == how);
            assert!(all.iter().any(done), "it never came to {how:?}");
        }
    });
}

/// Two chunks of which none is like the other, or nobody would need both.
const TWO: usize = TWINS - 1;

const HONEST: How = How {
    is: Is::Honest,
    begun: true,
    fast: TO_SENDER,
};

impl Trio {
    /// Hear all that's said, in turns, and `see` it.
    fn talk(&mut self, mut see: impl FnMut(usize, usize, &Msg)) {
        while let Some((a, b)) = [(S, A), (S, B), (A, S), (A, B), (B, S), (B, A)]
            .into_iter()
            .find(|(a, b)| self.said(*a, *b) > Some(0))
        {
            see(
                a,
                b,
                &self.all[a].ends[link(a, b)].as_ref().unwrap().said[0],
            );
            self.act(Act::Hear(a, b));
        }
    }
}

/// `B` may have the files too, but was never sent them. It only hears that
/// something's there, and nothing that it could ask for.
#[test]
fn who_was_not_sent_it_cannot_ask_for_it() {
    let tmp = tempfile::tempdir().unwrap();
    let first = Trio::sent(&tmp.path().join("first"), &[TWO]);
    let how = How {
        begun: false,
        ..HONEST
    };
    let mut w = Trio::new(tmp.path().join("w"), first, (&[TWO], how), &[]);
    let mut heard = 0;
    let shared = w.shared;
    let mut see = |a: usize, b: usize, m: &Msg| {
        if (a, b) == (A, B) {
            assert!(!format!("{m:?}").contains(&format!("{shared:?}")), "{m:?}");
            heard += usize::from(matches!(m, Msg::Shares { .. }));
        }
    };
    w.act(Act::Join(S, A));
    w.act(Act::Join(A, B));
    w.talk(&mut see);
    w.act(Act::Accept(A));
    for act in [Act::Tick, Act::Lose(A, B), Act::Join(A, B), Act::Tick] {
        w.act(act);
        w.talk(&mut see);
    }
    assert!(w.seen().got[0].files == 1 && heard > 0, "{heard}");
}

/// The sender comes back just as one of the others was asked for a list: nobody
/// waits for that one.
#[test]
fn the_sender_comes_back_in_the_middle() {
    let tmp = tempfile::tempdir().unwrap();
    let first = Trio::sent(&tmp.path().join("first"), &[TWO]);
    let mut w = Trio::new(tmp.path().join("w"), first, (&[TWO], HONEST), &[]);
    // `B` has it all, and `A` nothing.
    w.act(Act::Lose(S, A));
    w.act(Act::Lose(A, B));
    w.talk(|_, _, _| {});
    w.act(Act::Join(A, B));
    let asks = |m: &Msg| matches!(m, Msg::GetHashes { .. } | Msg::GetChunkMap { .. });
    let first = |w: &Trio, a: usize, b: usize| {
        let end = w.all[a].ends[link(a, b)].as_ref().unwrap();
        end.said.front().cloned()
    };
    while !first(&w, A, B).is_some_and(|m| asks(&m)) {
        match first(&w, B, A) {
            Some(_) => w.act(Act::Hear(B, A)),
            None if first(&w, A, B).is_some() => w.act(Act::Hear(A, B)),
            None => w.act(Act::Tick),
        };
    }
    w.act(Act::Join(S, A));
    w.talk(|_, _, _| {});
    assert_eq!(w.seen().got[0].files, 1, "{:?}", w.did);
}

/// Whatever `B` is doing when it's asked for something it has.
#[test]
fn what_is_there_is_never_denied() {
    let tmp = tempfile::tempdir().unwrap();
    let first = Trio::sent(&tmp.path().join("first"), &[SMALL, 9 * 4096]);
    let mut w = Trio::new(
        tmp.path().join("w"),
        first,
        (&[SMALL, 9 * 4096], HONEST),
        &[],
    );
    let req = ServeReq {
        id: w.shared,
        file: 0,
        index: 0,
    };
    let (asked, denied) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    for place in 0.. {
        w.restart();
        let mut amid = false;
        while w.seen().got[1].files < 2 {
            if w.said(B, S) > Some(0) || w.said(S, B) == Some(0) {
                let some = w.said(B, S) > Some(0);
                w.act(if some { Act::Hear(B, S) } else { Act::Tick });
                continue;
            }
            let there = w.all[B].here().iter().any(|c| (c.1, c.2) == (0, 0));
            let (node, a) = (w.all[B].node.clone(), w.all[A].id.peer_id());
            let count = (asked.clone(), denied.clone());
            let ask = Box::new(move || {
                let no = node.read_shared(a, &req).is_err();
                count.0.fetch_add(u64::from(there), Ordering::SeqCst);
                count.1.fetch_add(u64::from(there && no), Ordering::SeqCst);
            });
            amid |= disk::meanwhile(place, ask, || _ = w.act(Act::Hear(S, B)));
        }
        assert_eq!(denied.load(Ordering::SeqCst), 0, "at {place}");
        if !amid {
            println!("{place} {}", asked.load(Ordering::SeqCst));
            assert!(place > 10 && asked.load(Ordering::SeqCst) > 10, "{place}");
            return;
        }
    }
}

/// Also if it's done without a file that can't be had any more.
#[test]
fn who_gives_up_on_a_file_still_gives_the_others() {
    let tmp = tempfile::tempdir().unwrap();
    let sizes = [SMALL, TWO];
    let first = Trio::sent(&tmp.path().join("first"), &sizes);
    let mut w = Trio::new(tmp.path().join("w"), first, (&sizes, HONEST), &[]);
    std::fs::remove_file(w.dir.join("from/1")).unwrap();
    w.act(Act::Lose(S, A));
    while w.seen().got[1].files == 0 {
        let some = w.said(S, B) > Some(0);
        w.act(if some {
            Act::Hear(S, B)
        } else {
            Act::Hear(B, S)
        });
    }
    w.act(Act::Gone);
    w.all[B].node.fail_file(&w.ids[1], 1, "gone".into());
    let done = |v: Option<View>| v.is_some_and(|v| v.status == Status::Completed);
    assert!(done(w.view(B, 1)));
    for _ in 0..9 {
        w.talk(|_, _, _| {});
        w.act(Act::Tick);
    }
    assert_eq!(w.seen().got[0].files, 1, "{:?}", w.did);
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn both_get_it() {
    let first = How {
        begun: false,
        fast: SENDER,
        ..HONEST
    };
    explore(&[TWO], first, &[Act::Accept(A), Act::Accept(B)]);
    let slow = How { fast: &[], ..first };
    explore(&[TWO], slow, &[Act::Accept(A), Act::Accept(B)]);
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn some_die() {
    explore(&[TWO], HONEST, &[Act::Crash(A)]);
    explore(&[TWO], HONEST, &[Act::Crash(S)]);
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn the_sender_goes() {
    explore(&[TWO], HONEST, &[Act::Gone]);
    explore(&[TWO], HONEST, &[Act::Gone, Act::Crash(A)]);
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn connections_are_lost() {
    explore(&[TWO], HONEST, &[Act::Lose(A, B)]);
    explore(&[TWO], HONEST, &[Act::Lose(S, A)]);
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn they_change_their_mind() {
    explore(&[TWO], HONEST, &[Act::Pause(A), Act::Resume(A)]);
    explore(&[TWO], HONEST, &[Act::Cancel(A)]);
    explore(&[TWO], HONEST, &[Act::Leave(A)]);
    explore(&[TWO], HONEST, &[Act::Leave(S)]);
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn one_lies() {
    let lying = How {
        is: Is::Lying,
        ..HONEST
    };
    for n in 0..8 {
        explore(&[TWO], lying, &[Act::Lie(n)]);
    }
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn one_sends_nothing() {
    let mute = How {
        is: Is::Mute,
        ..HONEST
    };
    explore(&[TWO], mute, &[]);
}

#[test]
#[ignore = "takes long: see formal/check.sh"]
fn two_files() {
    explore(&[100, 101], HONEST, &[]);
    explore(&[TWO, 100], HONEST, &[]);
}
