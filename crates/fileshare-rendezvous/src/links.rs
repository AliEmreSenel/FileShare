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

    /// Those that have to be told that the connection ended.
    pub fn end(&mut self) -> (HashMap<u32, D>, HashMap<u32, C>) {
        (
            std::mem::take(&mut self.dials),
            std::mem::take(&mut self.open),
        )
    }
}
