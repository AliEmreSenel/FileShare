//! Several are sent the same files at once, and pass on to each other what they have.

use super::*;
use crate::wire::Sharing;

/// The others, as one of them knows them.
pub(super) struct Swarm {
    /// What it's called among them.
    pub id: TransferId,
    /// How many bytes came from them, and went to them.
    pub got: u64,
    pub given: u64,
}

impl Swarm {
    pub fn others(&self) -> impl Iterator<Item = &PeerId> {
        std::iter::empty()
    }
}

impl Transfer {
    /// What its user is told about the others.
    pub(super) fn sent_together(&self) -> Option<Shared> {
        None
    }
}

impl Node {
    pub(super) fn shares_over(&self, _st: &mut State, _id: &TransferId) {}

    pub(super) fn on_shares(&self, _ctx: &SessCtx, _id: TransferId, _what: Sharing) {}

    pub(super) fn share_with(&self, _st: &mut State, _ctx: &SessCtx) {}

    /// Those that pass on to each other what they have aren't the same any more.
    pub fn groups_changed(&self) {}
}
