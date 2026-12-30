//! The channels of a client on one connection to a relay, by their numbers.

#[cfg(kani)]
use fileshare_core::engine::small::HashMap;
#[cfg(not(kani))]
use std::collections::HashMap;

/// `D` waits for a channel to open, `C` is one that's open.
pub(crate) struct Links<D, C> {
    dials: HashMap<u32, D>,
    open: HashMap<u32, C>,
    /// How far the numbers were given, also over earlier connections.
    given: u32,
}

impl<D, C> Default for Links<D, C> {
    fn default() -> Self {
        Self {
            dials: HashMap::default(),
            open: HashMap::default(),
            given: 0,
        }
    }
}

impl<D, C> Links<D, C> {
    pub fn is_empty(&self) -> bool {
        self.dials.is_empty() && self.open.is_empty()
    }

    /// The number of a new channel: an odd one, as the relay gives the others.
    pub fn dial(&mut self, dial: D) -> u32 {
        loop {
            let chan = self.given + 1;
            self.given = self.given.wrapping_add(2);
            if !self.dials.contains_key(&chan) && !self.open.contains_key(&chan) {
                self.dials.insert(chan, dial);
                return chan;
            }
        }
    }

    /// Who waited for this one, and no longer has to.
    pub fn answer(&mut self, chan: u32) -> Option<D> {
        self.dials.remove(&chan)
    }

    pub fn open(&mut self, chan: u32, channel: C) {
        self.open.insert(chan, channel);
    }

    pub fn get(&self, chan: u32) -> Option<&C> {
        self.open.get(&chan)
    }

    pub fn close(&mut self, chan: u32) -> Option<C> {
        self.open.remove(&chan)
    }

    /// This one ended. After a new connection, another one may have its number.
    pub fn forget(&mut self, chan: u32, same: impl FnOnce(&C) -> bool) -> Option<C> {
        self.open.get(&chan).filter(|c| same(c))?;
        self.open.remove(&chan)
    }

    /// Those that have to be told that the connection ended.
    pub fn end(&mut self) -> (HashMap<u32, D>, HashMap<u32, C>) {
        (
            std::mem::take(&mut self.dials),
            std::mem::take(&mut self.open),
        )
    }
}

/// Two clients, and the relay between them.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::channels::{Channels, End};
    use fileshare_core::PeerId;

    #[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
    enum Has {
        Nothing,
        Dial,
        Link,
    }

    #[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
    enum Relay {
        /// It hasn't heard of it yet.
        New,
        /// The other one hasn't taken it yet.
        Asked,
        Open,
        Closed,
    }

    #[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
    enum What {
        First,
        Frame,
        Close,
    }

    #[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
    enum Close {
        No,
        /// It may overtake frames.
        Soon,
        /// It comes after them.
        Last,
    }

    /// What's on its way about a channel, in this order: that someone wants to open it or takes it,
    /// frames, and that it's closed.
    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Way {
        first: bool,
        sent: u64,
        came: u64,
        close: Close,
    }

    impl Way {
        const NOTHING: Self = Self {
            first: false,
            sent: 0,
            came: 0,
            close: Close::No,
        };

        /// Nothing was ever sent.
        fn is_new(&self) -> bool {
            self.is_empty() && self.sent == 0
        }

        fn is_empty(&self) -> bool {
            !self.first && self.sent == self.came && self.close == Close::No
        }

        /// Something of it arrives.
        fn comes(&mut self) -> What {
            let what = kani::any();
            let all = self.came == self.sent;
            kani::assume(match what {
                What::First => self.first,
                What::Frame => !self.first && !all,
                What::Close => !self.first && (self.close == Close::Soon || self.is_last() && all),
            });
            match what {
                What::First => self.first = false,
                What::Frame => self.came += 1,
                What::Close => self.close = Close::No,
            }
            what
        }

        fn is_last(&self) -> bool {
            self.close == Close::Last
        }
    }

    /// One end of a channel: its number, what its client has, and what's on its way to the relay
    /// and from there.
    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Side {
        chan: u32,
        has: Has,
        up: Way,
        down: Way,
    }

    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Channel {
        /// Which client opened it. That's its side 0.
        opener: bool,
        relay: Relay,
        sides: [Side; 2],
        /// Who closed it after all they had to say.
        ended: Option<bool>,
    }

    impl Channel {
        fn client(&self, side: usize) -> usize {
            usize::from(self.opener) ^ side
        }

        /// The end that a client has.
        fn of(&self, client: usize) -> &Side {
            &self.sides[self.client(client)]
        }

        /// Nobody knows of this end any more, or yet.
        fn is_free(&self, client: usize) -> bool {
            let side = self.client(client);
            let it = &self.sides[side];
            let relay = self.relay == Relay::Closed || self.relay == Relay::New && side == 1;
            relay && it.has == Has::Nothing && it.up.is_empty() && it.down.is_empty()
        }

        fn is_sound(&self, conns: &[Conn; 2]) -> bool {
            let [a, b] = &self.sides;
            let here = |side| conns[self.client(side)].here;
            let numbers = a.chan % 2 == 1 && b.chan % 2 == 0 && b.has != Has::Dial;
            let begins = a.has != Has::Link && a.up.sent == 0 && !a.up.is_last();
            // The other one doesn't know of it.
            let alone = b.has == Has::Nothing && b.up.is_new() && b.down.sent == 0;
            let stage = match self.relay {
                Relay::New => a.up.first && begins && a.down.is_new() && alone && b.down.is_new(),
                Relay::Asked => {
                    let refused = b.has == Has::Nothing && b.up.sent == 0;
                    let says = b.up.close != Close::No || !here(1);
                    let answer = b.down.first || b.up.first || refused && says;
                    begins && a.down.is_new() && answer
                }
                Relay::Open => !b.down.first && !b.up.first,
                Relay::Closed => true,
            };
            let order = (self.relay == Relay::New || !a.up.first)
                && (!a.down.first || begins)
                && (!b.down.first || alone);
            let whole = self.ended.is_none_or(|by| {
                let (from, to) = (&self.sides[usize::from(by)], &self.sides[usize::from(!by)]);
                let all = to.down.sent == from.up.sent;
                let had = from.has == Has::Nothing && !from.down.first;
                self.relay == Relay::Closed && all && had
            });
            numbers && stage && order && whole && self.is_told(conns, 0) && self.is_told(conns, 1)
        }

        /// What's sent goes on to the other side, or both hear that it ended.
        fn is_told(&self, conns: &[Conn; 2], side: usize) -> bool {
            let (it, to) = (&self.sides[side], &self.sides[1 - side].down);
            let conn = &conns[self.client(side)];
            let closed = self.relay == Relay::Closed;
            let frames = it.up.came <= it.up.sent && it.down.came <= it.down.sent;
            let goes_on = to.sent == it.up.came || closed && to.sent < it.up.came;
            let known = closed || self.relay == Relay::New && side == 1;
            let begins = it.up.sent == 0 && it.up.close == Close::No;
            let has = match it.has {
                Has::Dial => begins && (self.relay != Relay::Open || it.down.first),
                Has::Link => it.up.close == Close::No,
                Has::Nothing => true,
            };
            // Whoever has it hears that it's closed, and the relay hears that they don't.
            let hears = !closed || it.down.is_last() || !conn.there;
            let says = known
                || it.up.close != Close::No
                || it.down.first
                || !conn.here
                || side == 0 && self.relay != Relay::Open;
            let closes = it.down.close == Close::No || closed && it.down.is_last();
            let ends = (conn.here || it.has == Has::Nothing) && (conn.there || known);
            let nobody = it.has == Has::Nothing;
            let told = (says || !nobody) && (hears || nobody && (side == 0 || !it.down.first));
            frames && goes_on && has && closes && ends && told
        }
    }

    /// Whether the connection of a client is there, as far as it knows, and as far as the relay
    /// does.
    #[derive(Clone, Copy, kani::Arbitrary)]
    struct Conn {
        here: bool,
        there: bool,
    }

    /// Any two channels: what happens to one must do nothing to the other one.
    #[derive(Clone, Copy, kani::Arbitrary)]
    struct World {
        conns: [Conn; 2],
        channels: [Channel; 2],
    }

    impl World {
        fn any() -> Self {
            kani::any_where(|w: &Self| w.is_sound())
        }

        fn is_sound(&self) -> bool {
            let [a, b] = &self.channels;
            self.are_apart() && a.is_sound(&self.conns) && b.is_sound(&self.conns)
        }

        /// No two have the same number at a client. One that nobody knows of may be used again.
        fn are_apart(&self) -> bool {
            let [a, b] = &self.channels;
            let apart = |at| a.of(at).chan != b.of(at).chan || a.is_free(at) || b.is_free(at);
            apart(0) && apart(1)
        }

        fn which(&self, client: usize, has: Has) -> [Option<(u32, u8)>; 3] {
            let which = |n: usize| {
                let it = self.channels[n].of(client);
                (it.has == has).then_some((it.chan, n as u8))
            };
            [which(0), which(1), None]
        }

        fn links(&self, client: usize) -> Links<u8, u8> {
            Links {
                dials: HashMap::of(self.which(client, Has::Dial)),
                open: HashMap::of(self.which(client, Has::Link)),
                given: kani::any_where(|n| n % 2 == 0),
            }
        }

        /// That's what the client has, and nothing else.
        fn are(&self, client: usize, links: &Links<u8, u8>) -> bool {
            let same = |all: &HashMap<u32, u8>, has| {
                let which = self.which(client, has);
                let known = |n: usize| which[n].is_none_or(|(c, n)| all.get(&c) == Some(&n));
                let count = usize::from(which[0].is_some()) + usize::from(which[1].is_some());
                known(0) && known(1) && all.len() == count
            };
            same(&links.dials, Has::Dial) && same(&links.open, Has::Link)
        }

        fn ends(&self, n: usize) -> Option<(End, End, bool)> {
            let it = &self.channels[n];
            let end = |side: usize| End {
                conn: it.client(side) as u64,
                chan: it.sides[side].chan,
                peer: PeerId([0; 32]),
            };
            let active = it.relay == Relay::Open;
            (active || it.relay == Relay::Asked).then(|| (end(0), end(1), active))
        }

        fn relay(&self) -> Channels {
            Channels::with([self.ends(0), self.ends(1)])
        }

        /// That's what the relay knows, and nothing else.
        fn is(&self, relay: &Channels) -> bool {
            let ends = [self.ends(0), self.ends(1)];
            let known = |n: usize| {
                ends[n].is_none_or(|(a, b, active)| {
                    let (id, other) = (relay.id(a.conn, a.chan), relay.id(b.conn, b.chan));
                    let between = relay.between(a.conn, a.chan);
                    let open =
                        between.is_some_and(|(_, _, to)| (to.conn, to.chan) == (b.conn, b.chan));
                    id.is_some() && id == other && open == active
                })
            };
            let count = usize::from(ends[0].is_some()) + usize::from(ends[1].is_some());
            known(0) && known(1) && relay.len() == count
        }
    }

    /// Whatever comes from the relay is for the channel that has its number there, and nothing of
    /// it is missing.
    #[kani::proof]
    #[kani::unwind(5)]
    fn what_comes_is_for_that_link() {
        let mut w = World::any();
        let side = kani::any_where(|n: &usize| *n < 2);
        let client = w.channels[0].client(side);
        let mut links = w.links(client);
        kani::assume(w.conns[client].here && w.conns[client].there);
        let ended = w.channels[0].ended;
        let sent = w.channels[0].sides[1 - side].up.sent;
        let it = &mut w.channels[0].sides[side];
        let (chan, had) = (it.chan, it.has);
        let last = it.down;
        match it.down.comes() {
            What::First if side == 0 => match links.answer(chan) {
                Some(dial) => {
                    assert!(dial == 0);
                    links.open(chan, 0);
                    it.has = Has::Link;
                    kani::cover!(true, "it's open");
                }
                None => {
                    it.up.close = Close::Soon;
                    kani::cover!(true, "nobody waits for it any more");
                }
            },
            What::First if kani::any() => {
                assert!(links.get(chan).is_none());
                it.up.first = true;
                links.open(chan, 0);
                it.has = Has::Link;
                kani::cover!(true, "it's taken");
            }
            What::First => {
                it.up.close = Close::Soon;
                kani::cover!(true, "it's turned down");
            }
            What::Frame => {
                assert!(links.get(chan).copied() == (had == Has::Link).then_some(0));
                // It takes no more.
                if had == Has::Link && kani::any() {
                    assert!(links.close(chan) == Some(0));
                    (it.has, it.up.close) = (Has::Nothing, Close::Soon);
                    kani::cover!(true, "it takes no more");
                }
                kani::cover!(it.has == Has::Link && last.sent > last.came + 1, "a frame");
            }
            What::Close => {
                let told = (links.answer(chan), links.close(chan));
                assert!(told.0 == (had == Has::Dial).then_some(0));
                assert!(told.1 == (had == Has::Link).then_some(0));
                it.has = Has::Nothing;
                let whole = ended == Some(side == 0);
                assert!(!whole || last.came == sent);
                kani::cover!(told.0.is_some(), "who dials is told");
                kani::cover!(told.1.is_some() && whole && sent > 0, "all of it came");
            }
        }
        assert!(w.is_sound());
        assert!(w.are(client, &links));
    }

    /// What a client does by itself is about one channel, and whoever waits for one, or has one,
    /// hears that the connection ended.
    #[kani::proof]
    #[kani::unwind(5)]
    fn what_ends_is_that_link() {
        let mut w = World::any();
        let side = kani::any_where(|n: &usize| *n < 2);
        let client = w.channels[0].client(side);
        let mut links = w.links(client);
        kani::assume(w.conns[client].here);
        let other = w.channels[1].of(client).chan;
        let it = &mut w.channels[0].sides[side];
        let (chan, had) = (it.chan, it.has);
        match kani::any() {
            // They gave up before it was open. There may be no room to say so. Nobody waits for as
            // long as it takes until a number comes again.
            0u8 => {
                kani::assume(other != chan);
                assert!(links.answer(chan) == (had == Has::Dial).then_some(0));
                if had == Has::Dial {
                    it.has = Has::Nothing;
                    it.up.close = if kani::any() { Close::Soon } else { Close::No };
                    kani::cover!(true, "they gave up");
                }
            }
            1 => {
                kani::assume(had == Has::Link && it.up.sent < u64::MAX);
                it.up.sent += 1;
            }
            2 => {
                let ended = links.forget(chan, |link| *link == 0);
                assert!(ended.is_some() == (had == Has::Link));
                if had == Has::Link {
                    (it.has, it.up.close) = (Has::Nothing, Close::Last);
                    kani::cover!(it.up.sent > it.up.came, "it's over once all of it came");
                }
            }
            // One of an earlier connection.
            3 => assert!(links.forget(kani::any(), |link| *link == 2).is_none()),
            _ => {
                let (dials, open) = links.end();
                assert!(w.are(
                    client,
                    &Links {
                        dials,
                        open,
                        given: 0
                    }
                ));
                assert!(links.is_empty());
                w.conns[client].here = false;
                for channel in &mut w.channels {
                    channel.sides[channel.client(client)].has = Has::Nothing;
                }
                kani::cover!(true, "the connection ended");
            }
        }
        assert!(w.is_sound());
        assert!(w.are(client, &links));
    }

    /// Before anything happened.
    #[kani::proof]
    fn it_begins_soundly() {
        let side = |chan| Side {
            chan,
            has: Has::Nothing,
            up: Way::NOTHING,
            down: Way::NOTHING,
        };
        let none = Channel {
            opener: kani::any(),
            relay: Relay::Closed,
            sides: [side(1), side(2)],
            ended: None,
        };
        let w = World {
            conns: [Conn {
                here: true,
                there: true,
            }; 2],
            channels: [none; 2],
        };
        assert!(w.is_sound());
    }

    /// A new channel gets a number that no other one has.
    #[kani::proof]
    #[kani::unwind(5)]
    fn a_new_link_is_no_other() {
        let mut w = World::any();
        let client = kani::any_where(|n: &usize| *n < 2);
        kani::assume(w.channels[0].is_free(0) && w.channels[0].is_free(1));
        kani::assume(w.conns[client].here);
        let mut links = w.links(client);
        let chan = links.dial(0);
        let there = w.conns[client].there;
        let new = |chan, first| Side {
            chan,
            has: if first { Has::Dial } else { Has::Nothing },
            up: Way {
                first: first && there,
                ..Way::NOTHING
            },
            down: Way::NOTHING,
        };
        w.channels[0] = Channel {
            opener: client == 1,
            relay: if there { Relay::New } else { Relay::Closed },
            sides: [new(chan, true), new(kani::any_where(|n| n % 2 == 0), false)],
            ended: None,
        };
        let two = w.channels[1].of(client);
        assert!(two.has == Has::Nothing || two.chan != chan);
        // It comes again after 2^31 others: by then nothing is on its way for the last one.
        kani::assume(w.are_apart());
        assert!(w.is_sound() && w.are(client, &links));
        kani::cover!(there && two.has != Has::Nothing);
    }

    /// The relay hands on what comes to the other end of that channel, and to no other one. Only
    /// what's for one that's closed is lost.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_relay_hands_it_on() {
        let mut w = World::any();
        let side = kani::any_where(|n: &usize| *n < 2);
        let (client, far) = (w.channels[0].client(side), w.channels[0].client(1 - side));
        kani::assume(w.conns[client].there);
        let mut relay = w.relay();
        let known = w.channels[0].relay;
        let ends = |c: &Channel| c.sides.map(|s| s.chan);
        let (from, to) = (client as u64, far as u64);
        let last = w.channels[0].sides[side].up;
        let what = w.channels[0].sides[side].up.comes();
        let it = &mut w.channels[0];
        let chan = it.sides[side].chan;
        match what {
            What::First if side == 0 => {
                assert!(relay.id(from, chan).is_none());
                let new = kani::any_where(|n| n % 2 == 0 && relay.id(to, *n).is_none());
                it.sides[1].chan = new;
                it.relay = Relay::Closed;
                it.sides[0].down.close = Close::Last;
                if w.conns[far].there && kani::any() {
                    let end = |conn, chan| End {
                        conn,
                        chan,
                        peer: PeerId([0; 32]),
                    };
                    assert!(relay.open(end(from, chan), end(to, new)));
                    let it = &mut w.channels[0];
                    it.relay = Relay::Asked;
                    it.sides[0].down.close = Close::No;
                    it.sides[1].down.first = true;
                    kani::cover!(true, "the other one is asked");
                }
                kani::cover!(w.channels[0].relay == Relay::Closed, "it's refused");
                // It gives a number again after 2^31 others: by then nothing is on its way for the
                // last one.
                kani::assume(w.are_apart());
            }
            What::First => match relay.accept(from, chan) {
                Some(opener) => {
                    assert!(
                        known == Relay::Asked && (opener.conn, opener.chan) == (to, ends(it)[0])
                    );
                    it.relay = Relay::Open;
                    it.sides[0].down.first = true;
                    kani::cover!(true, "it's taken");
                }
                None => assert!(known == Relay::Closed),
            },
            What::Frame => match relay.between(from, chan) {
                Some((id, a, b)) => {
                    assert!(id == 1 && (a.conn, a.chan) == (from, chan));
                    assert!((b.conn, b.chan) == (to, ends(it)[1 - side]));
                    it.sides[1 - side].down.sent += 1;
                    kani::cover!(true, "a frame goes on");
                }
                None => assert!(known == Relay::Closed),
            },
            What::Close => {
                let id = relay.id(from, chan);
                assert!(id.is_none() == (known == Relay::Closed));
                if let Some([a, b]) = id.and_then(|id| relay.close(id)) {
                    let both = if side == 0 { [a, b] } else { [b, a] };
                    assert!(
                        both.map(|e| (e.conn, e.chan)) == [(from, chan), (to, ends(it)[1 - side])]
                    );
                    it.relay = Relay::Closed;
                    it.sides[1 - side].down.close = Close::Last;
                    it.ended = last.is_last().then_some(side == 1);
                    kani::cover!(
                        last.is_last() && last.sent > 0,
                        "it's over, and all of it came"
                    );
                }
            }
        }
        assert!(w.is_sound());
        assert!(w.is(&relay));
    }

    /// If the relay closes a channel, or a connection ends, both sides hear of it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_relay_tells_both() {
        let mut w = World::any();
        let mut relay = w.relay();
        let ended = kani::any::<bool>().then(|| kani::any_where(|n: &usize| *n < 2));
        let which = match ended {
            Some(client) => relay.of(client as u64),
            None => vec![kani::any_where(|n| relay.has(*n))],
        };
        for id in which {
            let it = &mut w.channels[id as usize - 1];
            let both = relay.close(id).unwrap();
            for (side, end) in both.into_iter().enumerate() {
                assert!((end.conn, end.chan) == (it.client(side) as u64, it.sides[side].chan));
                if ended.map(|n| n as u64) != Some(end.conn) {
                    it.sides[side].down.close = Close::Last;
                }
            }
            it.relay = Relay::Closed;
            kani::cover!(ended.is_none(), "one is closed");
            kani::cover!(ended.is_some() && id == 2, "all of a connection");
        }
        if let Some(client) = ended {
            kani::assume(w.conns[client].there);
            w.conns[client].there = false;
            // What it wanted to open is never heard of.
            for it in &mut w.channels {
                if it.relay == Relay::New && it.client(0) == client {
                    (it.relay, it.sides[0].up.first) = (Relay::Closed, false);
                }
            }
        }
        assert!(w.is_sound());
        assert!(w.is(&relay));
    }
}
