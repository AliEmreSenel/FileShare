//! All transfers there are. Those that are over, of which there can be any
//! number, are apart: nothing has to be done about them any more, so nobody who
//! looks for that goes through them.

use super::*;

#[derive(Default)]
pub(super) struct Transfers {
    going: HashMap<TransferId, Transfer>,
    over: HashMap<TransferId, Transfer>,
    /// Of what others are sent too: which ones it is here, by what it's called
    /// among them. If it's sent again, that's another one.
    shared: HashMap<TransferId, Vec<TransferId>>,
    /// Of those that are over: see [`given_up`](line::OnTheWay::given_up).
    back: HashMap<PeerId, u64>,
}

impl Transfers {
    pub fn get(&self, id: &TransferId) -> Option<&Transfer> {
        self.going.get(id).or_else(|| self.over.get(id))
    }

    pub fn get_mut(&mut self, id: &TransferId) -> Option<&mut Transfer> {
        match self.going.get_mut(id) {
            None => self.over.get_mut(id),
            t => t,
        }
    }

    pub fn contains_key(&self, id: &TransferId) -> bool {
        self.get(id).is_some()
    }

    pub fn insert(&mut self, id: TransferId, t: Transfer) {
        let swarm = t.swarm.as_ref().filter(|_| t.rec.role == Role::Receiver);
        if let Some(s) = swarm {
            let own = self.shared.entry(s.id).or_default();
            if !own.contains(&id) {
                own.push(id);
            }
        }
        self.over.remove(&id);
        self.going.insert(id, t);
    }

    pub fn remove(&mut self, id: &TransferId) -> Option<Transfer> {
        self.shared.retain(|_, own| {
            own.retain(|own| own != id);
            !own.is_empty()
        });
        let mut t = self.going.remove(id).or_else(|| self.over.remove(id))?;
        t.inflight.clear();
        self.gives_back(&mut t);
        Some(t)
    }

    fn gives_back(&mut self, t: &mut Transfer) {
        for (who, bytes) in t.inflight.given_up() {
            *self.back.entry(who).or_default() += bytes;
        }
    }

    /// What those that are over asked for and didn't get, since this was last asked.
    pub fn given_up(&mut self) -> HashMap<PeerId, u64> {
        std::mem::take(&mut self.back)
    }

    pub fn shared(&self, id: &TransferId) -> impl Iterator<Item = &Transfer> {
        self.shared
            .get(id)
            .into_iter()
            .flatten()
            .filter_map(|own| self.get(own))
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn values(&self) -> impl Iterator<Item = &Transfer> + Clone {
        self.going.values().chain(self.over.values())
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Transfer> {
        self.going.values_mut().chain(self.over.values_mut())
    }

    pub fn keys(&self) -> impl Iterator<Item = &TransferId> {
        self.going.keys().chain(self.over.keys())
    }

    /// Those that aren't over, or were only a moment ago.
    pub fn going(&self) -> impl Iterator<Item = &Transfer> + Clone {
        self.going.values()
    }

    pub fn going_mut(&mut self) -> impl Iterator<Item = &mut Transfer> {
        self.going.values_mut()
    }

    /// Those that are over by now go to the others.
    pub fn sort(&mut self) {
        let over = Vec::from_iter(self.going.extract_if(|_, t| t.is_over()));
        for (id, mut t) in over {
            t.inflight.clear();
            self.gives_back(&mut t);
            t.let_go();
            self.over.insert(id, t);
        }
    }
}

impl std::ops::Index<&TransferId> for Transfers {
    type Output = Transfer;

    fn index(&self, id: &TransferId) -> &Transfer {
        self.get(id).expect("no such transfer")
    }
}
