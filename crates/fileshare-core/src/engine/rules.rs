//! The rules of a transfer between two devices: what each side says, whether it runs, and how it
//! ended. No disk, no network, no clock: the engine asks here and does what comes out. The proofs
//! below hold for every state and every message, however late or repeated (`cargo kani`).
//!
//! Each side only ever says its *whole* state, with a number that grows with each change. The
//! higher number counts, so messages can get lost, come twice or in another order. A side repeats
//! itself on each new connection until the other has heard it.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Says {
    /// The sender: here are files for you.
    Gives,
    /// The receiver: nobody has answered yet.
    Thinks,
    /// The receiver wants it.
    Takes,
    /// The receiver has everything it wanted.
    Has,
    /// The receiver doesn't want it.
    No,
    /// Either of them ended it.
    Stops,
}

impl Says {
    fn sends(self, to: bool) -> bool {
        match self {
            Says::Gives => to,
            Says::Thinks | Says::Takes | Says::Has | Says::No => !to,
            Says::Stops => true,
        }
    }

    /// Nothing comes after this.
    fn last(self) -> bool {
        matches!(self, Says::Has | Says::No | Says::Stops)
    }
}

/// Why a side can't go on right now. More than one can hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(transparent)]
pub struct Waits(u16);

impl Waits {
    pub const NONE: Waits = Waits(0);
    /// Someone paused it. The only one that ends by hand.
    pub const PAUSED: Waits = Waits(1);
    /// Only a metered network is there.
    pub const METERED: Waits = Waits(1 << 1);
    /// The folder to save to can't be used: drive missing, no permission.
    pub const PLACE: Waits = Waits(1 << 2);
    /// No room to save.
    pub const FULL: Waits = Waits(1 << 3);
    /// Everything that can be had is there, but some files can't be read by the sender. Or it can't
    /// even list them.
    pub const FILES: Waits = Waits(1 << 4);
    /// A module it can't do without isn't there, or doesn't work.
    pub const MODULE: Waits = Waits(1 << 5);

    pub fn any(self) -> bool {
        self.0 != 0
    }

    pub fn has(self, one: Waits) -> bool {
        self.0 & one.0 != 0
    }

    pub fn with(self, one: Waits, on: bool) -> Waits {
        Waits(if on { self.0 | one.0 } else { self.0 & !one.0 })
    }
}

/// How many files and bytes the receiver wants, and how many it has to do without. Only to show.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Wanted {
    pub files: u64,
    pub bytes: u64,
    pub without: u64,
}

/// What a side says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Said {
    pub n: u64,
    pub says: Says,
    pub waits: Waits,
    pub wanted: Wanted,
}

impl Said {
    const fn first(n: u64, says: Says) -> Said {
        let wanted = Wanted {
            files: 0,
            bytes: 0,
            without: 0,
        };
        Said {
            n,
            says,
            waits: Waits::NONE,
            wanted,
        }
    }
}

/// A receiver that hasn't said anything yet.
const UNKNOWN: Said = Said::first(0, Says::Thinks);

/// How a transfer ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "snake_case")]
pub enum End {
    Complete,
    Declined,
    Cancelled,
}

/// What they get back for something they said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Nothing,
    /// What I say, so that they know theirs arrived.
    Mine,
    /// It has long ended, like this (see [`Deal::over`]).
    Over(End),
}

/// A transfer as one side sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct Deal {
    /// Whether this side is the sender.
    pub sends: bool,
    pub mine: Said,
    /// The newest I heard from them; number 0: nothing yet.
    pub theirs: Said,
    /// The newest number of mine that they have.
    pub heard: u64,
}

impl Deal {
    /// A new transfer to someone who hasn't heard of it.
    pub fn give() -> Deal {
        Deal {
            sends: true,
            mine: Said::first(1, Says::Gives),
            theirs: UNKNOWN,
            heard: 0,
        }
    }

    /// One that was offered to me with these words. None if a sender doesn't say that.
    pub fn take(theirs: Said) -> Option<Deal> {
        (theirs.says.sends(true) && theirs.n > 0).then_some(Deal {
            sends: false,
            mine: Said { n: 1, ..UNKNOWN },
            theirs,
            heard: 0,
        })
    }

    /// One that's over, and both know it.
    pub fn ended(sends: bool, how: End) -> Deal {
        let mut it = Deal {
            sends,
            ..Deal::give()
        };
        let says = match how {
            End::Complete => Says::Has,
            End::Declined => Says::No,
            End::Cancelled => Says::Stops,
        };
        let said = Said::first(1, says);
        (it.mine, it.theirs) = match sends {
            true => (Said::first(1, Says::Gives), said),
            false => (said, Said::first(1, Says::Gives)),
        };
        it.heard = 1;
        it
    }

    /// How it ended. What the receiver says counts more: it knows what it has.
    pub fn end(&self) -> Option<End> {
        let (s, r) = if self.sends {
            (self.mine, self.theirs)
        } else {
            (self.theirs, self.mine)
        };
        match (r.says, s.says) {
            (Says::Has, _) => Some(End::Complete),
            (Says::No, _) => Some(End::Declined),
            (Says::Stops, _) | (_, Says::Stops) => Some(End::Cancelled),
            _ => None,
        }
    }

    /// Whether files may move now.
    pub fn runs(&self) -> bool {
        let r = if self.sends { self.theirs } else { self.mine };
        self.end().is_none()
            && r.says == Says::Takes
            && !self.mine.waits.any()
            && !self.theirs.waits.any()
    }

    fn change(&mut self, new: Said) -> bool {
        let can = self.end().is_none() && new.says.sends(self.sends);
        let differs = Said {
            n: self.mine.n,
            ..new
        } != self.mine;
        if can && differs {
            // It counts here even if they pretend that they've heard all that can be said.
            self.mine = Said {
                n: self.mine.n.saturating_add(1),
                ..new
            };
        }
        can && differs
    }

    /// I say something else from now on. False if nothing changed: it's over, or I can't say that.
    pub fn say(&mut self, says: Says) -> bool {
        self.change(Said { says, ..self.mine })
    }

    /// A reason to wait came or went.
    pub fn wait(&mut self, why: Waits, on: bool) -> bool {
        self.change(Said {
            waits: self.mine.waits.with(why, on),
            ..self.mine
        })
    }

    /// I want this much.
    pub fn want(&mut self, wanted: Wanted) -> bool {
        self.change(Said {
            wanted,
            ..self.mine
        })
    }

    /// The same once more: whatever they gave up on before they heard this is worth another try.
    pub fn again(&mut self) -> bool {
        let can = self.end().is_none() && self.mine.n < u64::MAX;
        self.mine.n += u64::from(can);
        can
    }

    /// Whether what they found out after they had said `said` still counts.
    pub fn counts(&self, said: u64) -> bool {
        said >= self.theirs.n
    }

    /// They said this, and that they have mine up to `heard`.
    pub fn hear(&mut self, said: Said, heard: u64) -> Answer {
        // I was set back to an older state (a backup): what I say now has to be newer than that.
        if heard > self.mine.n && self.end().is_none() {
            self.mine.n = heard.saturating_add(1);
        }
        self.heard = self.heard.max(heard.min(self.mine.n));
        if !said.says.sends(!self.sends) {
            return Answer::Nothing;
        }
        if self.theirs.says.last() {
            // They were set back to an older state, if this isn't just an old message.
            return match self.end() {
                Some(end) if said.says != self.theirs.says => Answer::Over(end),
                _ => Answer::Nothing,
            };
        }
        if said.n <= self.theirs.n {
            return Answer::Nothing;
        }
        self.theirs = said;
        Answer::Mine
    }

    /// They have forgotten it, and how it ended. None: they never heard of it, so a sender has to
    /// offer it again.
    pub fn over(&mut self, how: Option<End>) {
        self.heard = self.mine.n;
        if self.end().is_some() {
            return;
        }
        let says = match (self.sends, how) {
            (true, None) => {
                (self.theirs, self.heard) = (UNKNOWN, 0);
                return;
            }
            (true, Some(End::Complete)) => Says::Has,
            (true, Some(End::Declined)) => Says::No,
            _ => Says::Stops,
        };
        self.theirs.says = says;
    }

    /// It's over and they know everything they have to: it can be forgotten here.
    pub fn settled(&self) -> bool {
        self.end().is_some() && (!self.mine.says.last() || self.heard == self.mine.n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whatever_they_say_they_heard_it_can_be_ended() {
        for heard in [0, 1, u64::MAX - 1, u64::MAX] {
            let mut deal = Deal::take(Said::first(1, Says::Gives)).unwrap();
            deal.hear(Said::first(2, Says::Gives), heard);
            assert!(deal.say(Says::Takes) && deal.wait(Waits::PAUSED, true));
            assert!(deal.say(Says::Stops) && deal.end() == Some(End::Cancelled));
        }
    }
}

#[cfg(kani)]
pub(super) mod proofs {
    use super::*;

    /// Something said earlier or just now, on its way.
    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Message {
        said: Said,
        heard: u64,
    }

    impl Deal {
        fn tells(&self) -> Message {
            Message {
                said: self.mine,
                heard: self.theirs.n,
            }
        }

        fn gets(&mut self, m: Message) -> Answer {
            self.hear(m.said, m.heard)
        }
    }

    /// `older` was said at some time by who now says `now`.
    fn was_said(older: Said, now: Said) -> bool {
        older.n <= now.n && (older == now || older.n < now.n && !older.says.last())
    }

    /// What can be on its way from `from`.
    fn may_come(m: Message, from: &Deal) -> bool {
        m.said.n > 0
            && m.said.says.sends(from.sends)
            && was_said(m.said, from.mine)
            && m.heard <= from.theirs.n
            // Who heard that it's over says nothing new after that.
            && (!from.theirs.says.last() || m.heard < from.theirs.n || m.said == from.mine)
    }

    /// What one side knows of the other is true, but maybe old.
    fn knows(a: &Deal, b: &Deal) -> bool {
        a.mine.says.sends(a.sends)
            && a.theirs.says.sends(!a.sends)
            && (a.theirs == UNKNOWN && a.sends || was_said(a.theirs, b.mine) && a.theirs.n > 0)
            && a.heard <= b.theirs.n
            && (!b.theirs.says.last() || a.heard < b.theirs.n || a.theirs == b.mine)
    }

    /// All that can ever be, for a sender and a receiver. The proofs show that nothing leads out of
    /// it: `it_starts`, `whatever_happens`. (2^64 changes of one transfer are left out.)
    fn may_be(s: &Deal, r: &Deal) -> bool {
        s.sends
            && !r.sends
            && s.mine.n > 0
            && r.mine.n > 0
            && s.mine.n < u64::MAX
            && r.mine.n < u64::MAX
            && knows(s, r)
            && knows(r, s)
    }

    pub fn two() -> (Deal, Deal) {
        let (s, r) = (kani::any(), kani::any());
        kani::assume(may_be(&s, &r));
        (s, r)
    }

    /// One of them does something, or gets something that was sent at any time.
    fn step(a: &mut Deal, b: &Deal) {
        match kani::any() {
            0u8 => a.say(kani::any()),
            1 => a.wait(kani::any(), kani::any()),
            2 => a.want(kani::any()),
            3 => a.again(),
            _ => {
                let m = kani::any();
                kani::assume(may_come(m, b));
                let answer = a.gets(m);
                // Nobody is told that it's over who doesn't know.
                if let Answer::Over(_) = answer {
                    assert!(b.end().is_some());
                }
                answer != Answer::Nothing
            }
        };
        kani::assume(a.mine.n < u64::MAX);
    }

    /// The offer may arrive at any time, also after the sender has said other things.
    #[kani::proof]
    fn it_starts() {
        let mut s = Deal::give();
        s.mine = kani::any();
        kani::assume(s.mine.says.sends(true) && s.mine.n > 0 && s.mine.n < u64::MAX);
        let offered: Said = kani::any();
        kani::assume(offered.n > 0 && offered.says.sends(true) && was_said(offered, s.mine));
        let r = Deal::take(offered);
        assert!(r.is_some_and(|r| may_be(&s, &r)));
    }

    #[kani::proof]
    fn whatever_happens() {
        let (mut s, mut r) = two();
        let (to_s, to_r): (Message, Message) = (kani::any(), kani::any());
        kani::assume(may_come(to_s, &r) && may_come(to_r, &s));
        let before = (s, r);
        if kani::any() {
            step(&mut s, &r);
        } else {
            step(&mut r, &s);
        }
        assert!(may_be(&s, &r));
        // What was on its way still is something that may come, and so is what they say now.
        assert!(may_come(to_s, &r) && may_come(to_r, &s));
        assert!(may_come(s.tells(), &s) && may_come(r.tells(), &r));
        // Over is over. Only "cancelled" can turn into what the receiver had said before that.
        for (was, is) in [(before.0, s), (before.1, r)] {
            match was.end() {
                None => {}
                Some(End::Cancelled) => assert!(is.end().is_some()),
                end => assert!(is.end() == end),
            }
            if was.settled() {
                assert!(is.settled() && is.end() == was.end());
            }
        }
    }

    /// Who forgets it, forgets the same end as the other one has.
    #[kani::proof]
    fn it_is_forgotten_only_if_both_know() {
        let (s, r) = two();
        if s.settled() {
            assert!(r.end() == s.end());
        }
        if r.settled() {
            assert!(s.end() == r.end());
        }
    }

    /// From anywhere: once they're connected, three messages are enough for both to know the same,
    /// and then it's quiet.
    #[kani::proof]
    fn after_three_messages_both_know_the_same() {
        let (s, r) = two();
        let (mut a, mut b) = if kani::any() { (s, r) } else { (r, s) };
        kani::assume(b.sends || b.theirs.n > 0);
        b.gets(a.tells());
        a.gets(b.tells());
        b.gets(a.tells());
        assert!(a.theirs == b.mine && b.theirs == a.mine);
        assert!(a.heard == a.mine.n && b.heard == b.mine.n);
        assert!(a.end() == b.end() && a.runs() == b.runs());
        assert!(a.end().is_none() || a.settled() && b.settled());
        assert!(a.gets(b.tells()) == Answer::Nothing && b.gets(a.tells()) == Answer::Nothing);
    }

    /// Set back to anything older (a backup): when both know the same again, it's not that one
    /// waits for ever for something the other has long ended.
    #[kani::proof]
    fn a_backup_catches_up() {
        let (s, r) = two();
        let (mut a, mut b) = if kani::any() { (s, r) } else { (r, s) };
        let old: Deal = kani::any();
        kani::assume(old.sends == a.sends && old.mine.says.sends(a.sends) && old.mine.n > 0);
        kani::assume(
            old.theirs.says.sends(!a.sends)
                && was_said(old.mine, a.mine)
                && old.heard <= old.mine.n,
        );
        kani::assume(
            old.theirs == UNKNOWN && a.sends || was_said(old.theirs, b.mine) && old.theirs.n > 0,
        );
        // One number stands for one thing said.
        kani::assume(old.mine.n != b.theirs.n || old.mine == b.theirs);
        a = old;
        for _ in 0..2 {
            tell(&mut a, &mut b);
            tell(&mut b, &mut a);
        }
        kani::assume(a.mine.n < u64::MAX);
        assert!(a.end() == b.end() || a.end().is_some() && b.end().is_some());
        assert!(a.end().is_some() || a.theirs == b.mine && b.theirs == a.mine);
    }

    fn tell(a: &mut Deal, b: &mut Deal) {
        if let Answer::Over(end) = b.gets(a.tells()) {
            a.over(Some(end));
        }
    }

    /// The sender couldn't read a file, and then it could again. Whatever else it said in between or
    /// after that, and in whatever order that arrives: the receiver doesn't wait for that file.
    #[kani::proof]
    fn nobody_waits_for_what_is_back() {
        let (mut s, mut r) = two();
        kani::assume(s.end().is_none() && r.end().is_none());
        // It says so with the number of what it had said when it looked.
        let looked = s.mine.n;
        if kani::any() {
            step(&mut s, &r);
        }
        kani::assume(s.again());
        kani::assume(s.mine.n < u64::MAX);
        if kani::any() {
            step(&mut s, &r);
        }
        let mut waits = false;
        let not = |r: &Deal, waits: &mut bool| *waits = r.counts(looked);
        let words = |r: &mut Deal, waits: &mut bool| {
            let before = r.theirs.n;
            r.gets(s.tells());
            *waits &= r.theirs.n == before;
        };
        if kani::any() {
            not(&r, &mut waits);
            words(&mut r, &mut waits);
        } else {
            words(&mut r, &mut waits);
            not(&r, &mut waits);
        }
        assert!(!waits);
    }

    /// Whatever someone sends who doesn't keep to the rules: mine only changes by what I do, and
    /// nothing breaks.
    #[kani::proof]
    fn anyone_may_say_anything() {
        let mut a: Deal = kani::any();
        kani::assume(a.mine.says.sends(a.sends) && a.theirs.says.sends(!a.sends));
        let was = a;
        if kani::any() {
            a.hear(kani::any(), kani::any());
        } else {
            a.over(kani::any());
        }
        assert!(a.mine.says == was.mine.says && a.mine.waits == was.mine.waits);
        assert!(a.theirs.says.sends(!a.sends));
        assert!(was.end().is_none() || a.end().is_some());
        // And I can always end it.
        a.say(Says::Stops);
        assert!(a.end().is_some());
    }
}
