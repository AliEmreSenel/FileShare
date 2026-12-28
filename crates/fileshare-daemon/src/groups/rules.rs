//! What the maker of a group and someone else know of each other, and what they
//! say: who's in it, and whether they want to be. Without names, a clock, a disk
//! or a network: [`super::book`] has them.
//!
//! Only the maker says who's in it, and only they say whether they want to be.
//! Both say all of it, with a number that grows with each change, until the other
//! has heard it. So messages can get lost, come twice or in another order. That
//! both know the same in the end is proven for every state and message below
//! (`cargo kani`).

use serde::{Deserialize, Serialize};

/// What the devices say to each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(super) enum Says {
    /// Its maker: this is how it is.
    Is(Is),
    /// Its maker: since this change you aren't in it, or there's no such group.
    Not(Option<u64>),
    /// To its maker: I know of this change, and want to be in it, or don't.
    Said(Said),
    /// To its maker: I know that I'm not in it, since then.
    Bye(Option<u64>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(super) struct Is {
    /// Greater with each change.
    pub seq: u64,
    /// Which time you were asked, and what you said last that was heard.
    pub asked: u64,
    pub heard: u64,
    pub yes: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(super) struct Said {
    pub seq: u64,
    pub asked: u64,
    /// Greater with each answer, and which of them you've heard.
    pub n: u64,
    pub heard: u64,
    /// None: the user wasn't there yet.
    pub yes: Option<bool>,
}

/// What the maker knows of someone who's in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(super) struct Asked {
    /// They pass on what's sent to the group.
    pub yes: Option<bool>,
    /// The change with which they were asked, and their last answer.
    asked: u64,
    n: u64,
    /// The last change they know of.
    got: u64,
}

/// What they know of it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(super) struct Answers {
    seq: u64,
    pub asked: u64,
    n: u64,
    /// With a no it's only here until its maker knows, and so that the user
    /// isn't asked the same twice.
    pub yes: Option<bool>,
    heard: u64,
}

/// What the maker knows of someone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(super) struct Maker {
    /// The last change, if there's such a group.
    pub seq: Option<u64>,
    /// If they're in it.
    pub one: Option<Asked>,
    /// They aren't any more since this change, and don't know.
    pub gone: Option<u64>,
}

/// The number of the next change. The time makes it newer than all this device
/// said before it was set back to an older state (a backup).
pub(super) fn next(seq: u64, now: u64) -> u64 {
    now.max(seq + 1)
}

impl Asked {
    /// They're asked, if they aren't in it already. Who said no is asked again.
    pub fn again(was: Option<Self>, seq: u64) -> Self {
        let still = was.filter(|p| p.yes != Some(false));
        still.unwrap_or(Self::now(seq))
    }

    fn now(seq: u64) -> Self {
        Self {
            yes: None,
            asked: seq,
            n: 0,
            got: 0,
        }
    }

    /// Whether they said yes before they said no.
    pub fn left(&self) -> bool {
        self.yes == Some(false) && self.n > 1
    }

    /// They haven't heard of it at all.
    pub fn unheard(&self) -> bool {
        self.got == 0
    }

    /// Whether it's not older than what they said last.
    pub fn counts(&self, said: &Said) -> bool {
        said.asked == self.asked && said.n >= self.n
    }
}

impl Maker {
    /// There's something they don't know. Who doesn't want to be in it needn't.
    pub fn waits(&self) -> bool {
        let one = self.one.filter(|p| p.yes != Some(false));
        self.gone.is_some() || one.is_some_and(|p| Some(p.got) < self.seq)
    }

    /// All that's between them and the user, whether they've heard it or not.
    pub fn says(&self) -> Option<Says> {
        let one = self.one.filter(|p| p.yes != Some(false));
        let is = one.and_then(|p| self.is(p));
        is.or(self.gone.map(|seq| Says::Not(Some(seq))))
    }

    fn is(&self, to: Asked) -> Option<Says> {
        Some(Says::Is(Is {
            seq: self.seq?,
            asked: to.asked,
            heard: to.n,
            yes: to.yes,
        }))
    }

    /// What they said, and what to say to that. `renamed`: they call themselves
    /// otherwise now.
    pub fn hears(&mut self, says: Says, renamed: bool, now: u64) -> Option<Says> {
        let said = match says {
            Says::Said(said) => said,
            Says::Bye(since) => {
                self.gone = self.gone.filter(|seq| !reaches(since, *seq));
                // Asked once more meanwhile.
                self.one = self.one.map(|p| Asked { got: 0, ..p });
                return None;
            }
            Says::Is(_) | Says::Not(_) => return None,
        };
        let Some(seq) = self.seq else {
            return Some(Says::Not(None));
        };
        let Some(p) = &mut self.one else {
            return Some(Says::Not(Some(seq.max(said.asked))));
        };
        if said.seq > seq || said.asked > p.asked {
            // This device was set back to an older state.
            let seq = next(seq, now);
            self.seq = Some(seq);
            if said.asked > p.asked {
                *p = Asked::now(seq);
            }
        } else if said.asked == p.asked {
            let was = *p;
            p.got = p.got.max(said.seq);
            if said.n > p.n {
                (p.yes, p.n) = (said.yes, said.n);
            }
            let agrees = p.yes == Some(true);
            if agrees != (was.yes == Some(true)) || agrees && renamed {
                self.seq = Some(next(seq, now));
            } else if (said.seq, said.n, said.heard, said.yes) == (seq, was.n, was.n, was.yes) {
                return None;
            }
        }
        self.one.and_then(|p| self.is(p))
    }
}

/// Whether who wasn't in it since then isn't now, if they were asked at `asked`.
fn reaches(since: Option<u64>, asked: u64) -> bool {
    since.is_none_or(|since| since >= asked)
}

impl Answers {
    /// What the maker said, and what to say to that.
    pub fn hears(it: &mut Option<Self>, says: Says) -> Option<Says> {
        match says {
            Says::Is(is) => {
                let was = it.unwrap_or_default();
                if (is.asked, is.seq) < (was.asked, was.seq) {
                    // It's an old message, or its maker was set back to an older state.
                    return Some(was.said());
                }
                let new = Self {
                    asked: is.asked,
                    ..Self::default()
                };
                let mut new = if is.asked > was.asked { new } else { was };
                new.seq = is.seq;
                if is.heard > new.n || is.heard == new.n && is.yes != new.yes {
                    // What this device said there before is lost here.
                    new.n = is.heard.saturating_add(1);
                }
                new.heard = new.heard.max(is.heard);
                *it = Some(new);
                Some(new.said())
            }
            Says::Not(since) => {
                // Unless they were asked again since.
                *it = it.filter(|it| !reaches(since, it.asked));
                Some(Says::Bye(since))
            }
            Says::Said(_) | Says::Bye(_) => None,
        }
    }

    /// Whether it's as the maker says here, and not newer.
    pub fn is_of(&self, is: &Is) -> bool {
        (self.asked, self.seq) == (is.asked, is.seq)
    }

    /// The user wants to be in it, or doesn't.
    pub fn answer(&mut self, yes: bool) {
        (self.yes, self.n) = (Some(yes), self.n.saturating_add(1));
    }

    pub fn waits(&self) -> bool {
        self.n > self.heard
    }

    /// All that's between the user and its maker, whether they've heard it or not.
    pub fn says(&self) -> Option<Says> {
        (self.yes != Some(false) || self.waits()).then(|| self.said())
    }

    fn said(&self) -> Says {
        Says::Said(Said {
            seq: self.seq,
            asked: self.asked,
            n: self.n,
            heard: self.heard,
            yes: self.yes,
        })
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// More changes than there can be. An older state of this device, before a backup was put back,
    /// doesn't know of a later one either.
    const END: u64 = u64::MAX - 16;

    impl Maker {
        /// What can be with this device alone.
        fn may_be(&self) -> bool {
            let last = self.seq.unwrap_or(END);
            let one = self.one.is_none_or(|p| {
                self.seq.is_some()
                    && self.gone.is_none()
                    && (1..=last).contains(&p.asked)
                    && p.got <= last
                    && p.n < END
                    && (p.n > 0 || p.yes.is_none())
            });
            one && (1..=END).contains(&last) && self.gone.is_none_or(|gone| gone <= last)
        }

        /// The group changes, whatever for.
        fn changes(&mut self) {
            self.seq = self.seq.map(|seq| next(seq, kani::any()));
            kani::assume(self.seq < Some(END));
        }
    }

    impl Answers {
        fn may_be(&self) -> bool {
            (1..=self.seq).contains(&self.asked)
                && self.seq <= END
                && self.heard <= self.n
                && self.n < END
                && (self.n > 0 || self.yes.is_none())
        }
    }

    /// All that can ever be, for the maker and someone else, if neither is set back to an older
    /// state. The proofs show that nothing leads out of it.
    fn may_both_be(maker: &Maker, one: &Option<Answers>) -> bool {
        let last = maker.seq.unwrap_or(END);
        let both = match (maker.one, one) {
            (Some(p), Some(it)) if p.asked == it.asked => {
                p.got <= it.seq && it.heard <= p.n && p.n <= it.n && (p.n < it.n || p.yes == it.yes)
            }
            // They don't know that they were asked.
            (Some(p), it) => {
                p == Asked {
                    got: 0,
                    ..Asked::now(p.asked)
                } && it.is_none_or(|it| it.asked < p.asked)
            }
            (None, Some(it)) => maker.gone.is_none_or(|gone| it.asked < gone),
            (None, None) => true,
        };
        both && maker.may_be() && one.is_none_or(|it| it.may_be() && it.seq <= last)
    }

    /// What the maker may have said to them, just now or at any time.
    fn maker_said(says: Says, maker: &Maker) -> bool {
        let last = maker.seq.unwrap_or(END);
        match says {
            Says::Is(is) => {
                let one = maker.one.is_none_or(|p| {
                    is.asked < p.asked
                        || is.asked == p.asked
                            && (is.heard < p.n || (is.heard, is.yes) == (p.n, p.yes))
                });
                one && (1..=is.seq).contains(&is.asked)
                    && is.seq <= last
                    && is.heard < END
                    && (is.heard > 0 || is.yes.is_none())
                    && maker.gone.is_none_or(|gone| is.asked < gone)
            }
            Says::Not(None) => maker.seq.is_none(),
            Says::Not(Some(since)) => since <= last && maker.one.is_none_or(|p| since < p.asked),
            Says::Said(_) | Says::Bye(_) => false,
        }
    }

    /// The same for them.
    fn one_said(says: Says, maker: &Maker, one: &Option<Answers>) -> bool {
        let last = maker.seq.unwrap_or(END);
        match says {
            Says::Said(said) => {
                let answer = maker.one.is_none_or(|p| {
                    said.asked < p.asked
                        || said.asked == p.asked
                            && one.is_some_and(|it| {
                                it.asked == said.asked
                                    && said.seq <= it.seq
                                    && said.heard <= it.heard
                                    && (said.n < it.n || (said.n, said.yes) == (it.n, it.yes))
                            })
                });
                answer && said.asked <= said.seq && said.seq <= last
            }
            Says::Bye(None) => maker.seq.is_none(),
            Says::Bye(Some(since)) => since <= last && maker.one.is_none_or(|p| since < p.asked),
            Says::Is(_) | Says::Not(_) => false,
        }
    }

    /// Whether they know the same: it's in the group with that answer, or for both
    /// of them it isn't.
    fn same(maker: &Maker, one: &Option<Answers>) -> bool {
        let no = |yes| yes == Some(false);
        let out = maker.one.is_none_or(|p| no(p.yes)) && one.is_none_or(|it| no(it.yes));
        out || maker.one.zip(*one).is_some_and(|(p, it)| {
            (p.asked, p.n, p.yes) == (it.asked, it.n, it.yes) && maker.seq == Some(it.seq)
        })
    }

    fn two() -> (Maker, Option<Answers>) {
        let (maker, one) = (kani::any(), kani::any());
        kani::assume(may_both_be(&maker, &one));
        (maker, one)
    }

    /// A group begins, and whoever isn't in it has never heard of it.
    #[kani::proof]
    fn it_begins() {
        let maker = Maker {
            seq: Some(kani::any()),
            one: None,
            gone: None,
        };
        kani::assume(maker.seq > Some(0) && maker.seq < Some(END));
        assert!(may_both_be(&maker, &None));
    }

    /// Whatever the two do, and whatever comes of all that they've ever said, in
    /// any order and as often as it likes: only what can be comes of it.
    #[kani::proof]
    fn whatever_happens() {
        let (mut maker, mut one) = two();
        // On their way.
        let (to_one, to_maker, old, older) = (kani::any(), kani::any(), kani::any(), kani::any());
        kani::assume(maker_said(to_one, &maker) && maker_said(old, &maker));
        kani::assume(one_said(to_maker, &maker, &one) && one_said(older, &maker, &one));
        let (was, has) = (maker, one);
        let (mut by_maker, mut by_one) = (None, None);
        match kani::any() {
            0 => {
                by_maker = maker.hears(to_maker, kani::any(), kani::any());
                kani::assume(maker.seq < Some(END));
            }
            1 => {
                by_one = Answers::hears(&mut one, to_one);
                kani::assume(one.is_none_or(|it| it.n < END));
            }
            2u8 => {
                if let Some(it) = &mut one {
                    it.answer(kani::any());
                    kani::assume(it.n < END);
                }
            }
            // Someone else in it did something, or its name is another.
            3 => maker.changes(),
            4 => {
                maker.changes();
                maker.one = maker.seq.map(|seq| Asked::again(maker.one, seq));
                maker.gone = None;
            }
            5 => {
                kani::assume(maker.one.is_some());
                maker.changes();
                (maker.one, maker.gone) = (None, maker.seq);
            }
            _ => {
                maker.changes();
                if maker.one.take().is_some() {
                    maker.gone = maker.seq;
                }
                maker.seq = None;
            }
        }
        assert!(may_both_be(&maker, &one));
        assert!(maker_said(old, &maker) && one_said(older, &maker, &one));
        assert!(by_maker.is_none_or(|says| maker_said(says, &maker)));
        assert!(by_one.is_none_or(|says| one_said(says, &maker, &one)));
        // What the group's others are told of them has a new number each time.
        let agrees = |maker: &Maker| maker.one.is_some_and(|p| p.yes == Some(true));
        assert!(agrees(&was) == agrees(&maker) || was.seq != maker.seq);
        kani::cover!(was != maker && agrees(&maker));
        kani::cover!(has != one && one.is_none());
    }

    /// Who waits for nothing knows the same as the other. Except someone who's
    /// been away for so long that nobody told them they're out: they ask.
    #[kani::proof]
    fn who_waits_for_nothing_knows_the_same() {
        let (maker, one) = two();
        if !maker.waits() && !one.is_some_and(|it| it.waits()) {
            assert!(same(&maker, &one) || maker.one.is_none() && one.unwrap().says().is_some());
        }
    }

    /// They're there: so much has to arrive until both know the same, whatever
    /// they knew before. Even if one of them was set back to an older state.
    #[kani::proof]
    #[kani::unwind(9)]
    fn both_know_the_same_in_the_end() {
        let (mut maker, mut one): (Maker, Option<Answers>) = (kani::any(), kani::any());
        kani::assume(maker.may_be() && one.is_none_or(|it| it.may_be()));
        let now = kani::any();
        kani::assume(now < END && maker.seq.is_none_or(|seq| seq < now));
        kani::assume(one.is_none_or(|it| it.seq < now));
        // Both speak first, and answer what they hear in turn.
        let mut to_maker = [one.and_then(|it| it.says()), None];
        let mut to_one = [maker.says(), None];
        for _ in 0..7 {
            let by_one = to_one.map(|says| Answers::hears(&mut one, says?));
            to_one = to_maker.map(|says| maker.hears(says?, false, now));
            to_maker = by_one;
        }
        assert!(same(&maker, &one));
        assert!(to_maker == [None; 2] && to_one == [None; 2]);
        assert!(!maker.waits() && !one.is_some_and(|it| it.waits()));
    }

    /// Whatever anyone makes up: the user is in it only if they said so
    /// themselves, and the maker takes nobody for in it who didn't say so.
    #[kani::proof]
    fn nobody_else_says_yes() {
        let (mut maker, mut one): (Maker, Option<Answers>) = (kani::any(), kani::any());
        let (was, had, says) = (maker, one, kani::any());
        kani::assume(maker.seq < Some(END));
        if kani::any() {
            maker.hears(says, kani::any(), kani::any());
            assert!(maker.one.is_some() == was.one.is_some());
            let yes = |p: Asked| p.yes == Some(true);
            if let Some(p) = maker.one.filter(|p| yes(*p)) {
                let before = was.one.is_some_and(|w| yes(w) && w.asked == p.asked);
                let now =
                    matches!(says, Says::Said(s) if s.yes == Some(true) && s.asked == p.asked);
                assert!(before || now);
            }
        } else {
            Answers::hears(&mut one, says);
            if let Some(it) = one.filter(|it| it.yes.is_some()) {
                assert!(had.is_some_and(|h| (h.asked, h.yes) == (it.asked, it.yes)));
            }
        }
    }
}
