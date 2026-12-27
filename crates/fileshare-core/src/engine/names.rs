//! What to show devices as. Anyone can call themselves like someone the user
//! knows: whoever it's less sure of is marked with the start of their ID.

use crate::{
    manifest::{name_mark, seen_name, shown_name},
    store::PeerEntry,
    PeerId,
};
use std::collections::{HashMap, HashSet};

/// How sure it is that someone is who they're called.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sure {
    /// They say so.
    No,
    /// They're someone the user knows.
    Known,
    Verified,
    /// The user called them that.
    Named,
}

impl Sure {
    fn of(e: &PeerEntry) -> Self {
        match e {
            _ if e.nickname => Self::Named,
            _ if e.verified => Self::Verified,
            _ if !e.is_stranger() && !e.blocked => Self::Known,
            _ => Self::No,
        }
    }
}

#[derive(Default)]
pub(super) struct Names {
    /// Those the user knows, by what their names look like.
    known: HashMap<String, Vec<(Sure, PeerId)>>,
    shown: HashMap<PeerId, String>,
    /// Who's shown as something else than before, or somewhere else, and nobody
    /// has been told.
    changed: HashSet<PeerId>,
}

impl Names {
    /// These are all there are, and what they call themselves, or the user them.
    pub fn sort(&mut self, peers: &HashMap<PeerId, PeerEntry>) {
        self.known.clear();
        // Nobody hears from who's blocked, so they aren't taken for anyone.
        let known = |e: &PeerEntry| !e.is_stranger() && !e.blocked;
        for (peer, e) in peers.iter().filter(|(_, e)| known(e)) {
            if let Some(name) = &e.name {
                for seen in seen_name(name) {
                    let same = self.known.entry(seen).or_default();
                    same.push((Sure::of(e), *peer));
                }
            }
        }
        let shown = peers.iter().filter_map(|(peer, e)| {
            let name = e.name.as_deref()?;
            let name = match e.nickname {
                true => name.to_string(),
                false => self.of(peer, Some(e), name)?,
            };
            Some((*peer, name))
        });
        let shown: HashMap<_, _> = shown.collect();
        let new = |(peer, name): &(&PeerId, &String)| self.shown.get(peer) != Some(name);
        let new: Vec<_> = shown.iter().filter(new).map(|(peer, _)| *peer).collect();
        self.changed.extend(new);
        self.shown = shown;
    }

    /// What to show `peer` as, who calls themselves this. `None` if that's
    /// nothing one could show.
    pub fn of(&self, peer: &PeerId, e: Option<&PeerEntry>, name: &str) -> Option<String> {
        let name = shown_name(name)?;
        let sure = e.map_or(Sure::No, Sure::of);
        let seen = seen_name(&name);
        let mut same = seen.iter().filter_map(|s| self.known.get(s)).flatten();
        Some(match same.any(|(s, p)| p != peer && *s >= sure) {
            true => name + &name_mark(peer),
            false => name,
        })
    }

    pub fn shown(&self, peer: &PeerId) -> Option<String> {
        self.shown.get(peer).cloned()
    }

    /// Everyone's to be told of this one.
    pub fn tell(&mut self, peer: PeerId) {
        self.changed.insert(peer);
    }

    pub fn changed(&mut self) -> HashSet<PeerId> {
        std::mem::take(&mut self.changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    /// Two with one name, in each way the user can know them: it's never the one
    /// it's more sure of that's marked, and one of them always is if the user
    /// knows either.
    #[test]
    fn whoever_is_less_sure_is_marked() {
        let [a, b] = [1, 2].map(|n| Identity::from_seed([n; 32]).peer_id());
        // Not at all, blocked, as a contact, one that was checked, or that the
        // user gave that name.
        let kinds = [0, 0, 1, 2, 3];
        let kinds: Vec<_> = kinds.into_iter().enumerate().collect();
        let kinds = kinds.iter().map(|(n, how)| {
            let entry = PeerEntry {
                name: Some("Bob".into()),
                last_seen: 1,
                added: Some(*how == 1),
                verified: *how == 2,
                nickname: *how == 3,
                blocked: *n == 1,
                ..PeerEntry::default()
            };
            (*how, entry)
        });
        let kinds: Vec<_> = kinds.collect();
        for &(i, ref one) in &kinds {
            for &(j, ref other) in &kinds {
                let mut names = Names::default();
                let other = PeerEntry {
                    name: Some("bob ".into()),
                    ..other.clone()
                };
                names.sort(&HashMap::from([(a, one.clone()), (b, other)]));
                let marked = [a, b].map(|p| names.shown(&p).unwrap().ends_with(')'));
                // What the user called them stays, also if that's twice the same.
                let expected = [i <= j && j > 0 && i < 3, j <= i && i > 0 && j < 3];
                assert_eq!(marked, expected, "{i} {j}");
                assert_eq!(names.changed().len(), 2);
            }
        }
    }
}
