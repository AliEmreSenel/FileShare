//! The channels of a relay: which two connections each is between, and what
//! both of them call it.

#[cfg(kani)]
use fileshare_core::engine::small::HashMap;
use fileshare_core::PeerId;
#[cfg(not(kani))]
use std::collections::HashMap;

/// One end of a channel. Who opened it calls it by an odd number, and the other
/// one by an even one: so neither takes a number that the other gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) struct End {
    pub conn: u64,
    pub chan: u32,
    pub peer: PeerId,
}

impl End {
    fn key(&self) -> (u64, u32) {
        (self.conn, self.chan)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) struct Channel {
    pub opener: End,
    pub target: End,
    /// The other one took it.
    active: bool,
    /// What one side has sent before the other one, which pays for it, has said
    /// anything. None once it has.
    pub unasked: Option<usize>,
}

#[derive(Default)]
pub(crate) struct Channels {
    last: u64,
    all: HashMap<u64, Channel>,
    opened: HashMap<(u64, u32), u64>,
    taken: HashMap<(u64, u32), u64>,
}

fn is_opener(chan: u32) -> bool {
    chan % 2 == 1
}

impl Channels {
    pub fn len(&self) -> usize {
        self.all.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, &Channel)> + Clone {
        self.all.iter().map(|(id, channel)| (*id, channel))
    }

    /// Which one that connection calls by this number.
    pub fn id(&self, conn: u64, chan: u32) -> Option<u64> {
        let all = match is_opener(chan) {
            true => &self.opened,
            false => &self.taken,
        };
        all.get(&(conn, chan)).copied()
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut Channel> {
        self.all.get_mut(&id)
    }

    /// Still the same, and not another one with the same numbers.
    pub fn has(&self, id: u64) -> bool {
        self.all.contains_key(&id)
    }

    /// Both numbers have to be right, and free.
    pub fn open(&mut self, opener: End, target: End) -> bool {
        let right = is_opener(opener.chan) && !is_opener(target.chan);
        let used = |end: &End| self.id(end.conn, end.chan).is_some();
        if !right || used(&opener) || used(&target) {
            return false;
        }
        self.last += 1;
        self.opened.insert(opener.key(), self.last);
        self.taken.insert(target.key(), self.last);
        let new = Channel {
            opener,
            target,
            active: false,
            unasked: Some(0),
        };
        self.all.insert(self.last, new);
        true
    }

    /// Whoever it was opened to takes it. Who opened it.
    pub fn accept(&mut self, conn: u64, chan: u32) -> Option<End> {
        let id = self.id(conn, chan).filter(|_| !is_opener(chan))?;
        let channel = self.all.get_mut(&id).filter(|c| !c.active)?;
        channel.active = true;
        Some(channel.opener)
    }

    /// Which channel this is, if it's open, from which of its ends, and to which.
    pub fn between(&self, conn: u64, chan: u32) -> Option<(u64, End, End)> {
        let id = self.id(conn, chan)?;
        let channel = self.all.get(&id).filter(|c| c.active)?;
        Some(match is_opener(chan) {
            true => (id, channel.opener, channel.target),
            false => (id, channel.target, channel.opener),
        })
    }

    /// Both ends of it, which are free again.
    pub fn close(&mut self, id: u64) -> Option<[End; 2]> {
        let Channel { opener, target, .. } = self.all.remove(&id)?;
        self.opened.remove(&opener.key());
        self.taken.remove(&target.key());
        Some([opener, target])
    }

    /// Those of a connection.
    pub fn of(&self, conn: u64) -> Vec<u64> {
        let its = |c: &Channel| c.opener.conn == conn || c.target.conn == conn;
        self.iter().filter(|(_, c)| its(c)).map(|c| c.0).collect()
    }
}

#[cfg(kani)]
impl Channels {
    /// With these: who opened it, to whom, and whether that one took it.
    pub fn with(these: [Option<(End, End, bool)>; 2]) -> Self {
        let of = |n: usize| these[n].map(|it| (n as u64 + 1, it));
        let channel = |(id, (opener, target, active))| {
            let unasked = None;
            let channel = Channel {
                opener,
                target,
                active,
                unasked,
            };
            (id, channel)
        };
        let opened = |n| of(n).map(|(id, (end, ..))| (end.key(), id));
        let taken = |n| of(n).map(|(id, (_, end, _))| (end.key(), id));
        Self {
            last: 2,
            all: HashMap::of([of(0).map(channel), of(1).map(channel), None]),
            opened: HashMap::of([opened(0), opened(1), None]),
            taken: HashMap::of([taken(0), taken(1), None]),
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Each number stands for one channel, and each channel has both of its own.
    fn is_sound(it: &Channels) -> bool {
        let named = |all: &HashMap<(u64, u32), u64>, opener: bool| {
            all.each().iter().flatten().all(|((conn, chan), id)| {
                let end = |c: &Channel| if opener { c.opener } else { c.target };
                let of = it.all.get(id).map(end);
                is_opener(*chan) == opener && of.is_some_and(|end| end.key() == (*conn, *chan))
            })
        };
        let all = it.all.each().iter().flatten().all(|(id, c)| {
            let ends = is_opener(c.opener.chan) && !is_opener(c.target.chan);
            let named = it.opened.get(&c.opener.key()) == Some(id);
            ends && named && it.taken.get(&c.target.key()) == Some(id) && *id <= it.last
        });
        all && named(&it.opened, true) && named(&it.taken, false)
    }

    /// Any with up to two, as what's done is about one, and any other one has to stay as it is.
    fn any() -> Channels {
        let maybe = |some| kani::any::<bool>().then_some(some);
        let ids: [u64; 2] = kani::any();
        let all: [Channel; 2] = kani::any();
        kani::assume(ids[0] != ids[1]);
        let some = [maybe(()), maybe(())];
        let is = |n: usize| some[n].map(|()| (ids[n], all[n]));
        let opened = |n: usize| is(n).map(|(id, c)| (c.opener.key(), id));
        let taken = |n: usize| is(n).map(|(id, c)| (c.target.key(), id));
        kani::assume(all[0].opener.key() != all[1].opener.key());
        kani::assume(all[0].target.key() != all[1].target.key());
        let it = Channels {
            last: kani::any(),
            all: HashMap::of([is(0), is(1), None]),
            opened: HashMap::of([opened(0), opened(1), None]),
            taken: HashMap::of([taken(0), taken(1), None]),
        };
        kani::assume(it.last < u64::MAX && is_sound(&it));
        it
    }

    /// Whatever is done with one: the others stay as they are.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_number_stays_its_own() {
        let mut it = any();
        let (conn, chan) = kani::any();
        let was = it.between(conn, chan);
        let one = match kani::any() {
            0u8 => {
                let (opener, target): (End, End) = kani::any();
                it.open(opener, target).then_some(it.last)
            }
            1 => {
                let (conn, chan) = kani::any();
                let id = it.id(conn, chan);
                it.accept(conn, chan).and(id)
            }
            _ => {
                let id = kani::any();
                let ends = it.close(id);
                let free = |end: End| it.id(end.conn, end.chan).is_none();
                assert!(!it.has(id) && ends.is_none_or(|[a, b]| free(a) && free(b)));
                ends.map(|_| id)
            }
        };
        assert!(is_sound(&it));
        let now = it.between(conn, chan);
        assert!(was == now || one == was.or(now).map(|(id, ..)| id));
    }

    /// What goes in at one end comes out at the other one, and what that one sends comes back.
    #[kani::proof]
    #[kani::unwind(34)]
    fn what_goes_in_comes_out_at_the_other_end() {
        let it = any();
        let (conn, chan) = kani::any();
        if let Some((id, from, to)) = it.between(conn, chan) {
            assert!(from.key() == (conn, chan));
            assert!(it.between(to.conn, to.chan) == Some((id, to, from)));
        }
    }
}
