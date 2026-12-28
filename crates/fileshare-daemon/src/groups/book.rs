//! Who's in which group, and who knows that. What's said about it, and what
//! comes of that, is in [`super::rules`].

use super::rules::{next, Answers, Asked, Is, Maker, Said, Says};
use fileshare_core::{
    manifest::{hidden, TransferId},
    PeerId,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// What everyone who's in it is told fits into one message.
pub(super) const MOST: usize = 200;
/// So many groups of one person.
const MANY: usize = 64;
/// So many questions of people the user doesn't know wait for an answer.
const STRANGE: usize = 8;
/// Someone who wasn't there for so long isn't looked for any more.
const LONG: u64 = 30 * 24 * 3600;

/// What the devices say to each other, as [`Says`].
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Note {
    Is {
        id: TransferId,
        name: String,
        /// Everyone who wants to be in it, with the name they gave.
        people: Vec<(PeerId, Option<String>)>,
        #[serde(flatten)]
        it: Is,
    },
    Not {
        id: TransferId,
        seq: Option<u64>,
    },
    Said {
        id: TransferId,
        #[serde(flatten)]
        it: Said,
        #[serde(default)]
        name: Option<String>,
    },
    Bye {
        id: TransferId,
        seq: Option<u64>,
    },
}

/// Someone in a group of this device's user.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Member {
    /// What `send` takes, and the device, if that's one.
    pub to: String,
    pub peer: Option<PeerId>,
    /// What they call themselves.
    pub calls: Option<String>,
    #[serde(flatten)]
    pub knows: Asked,
    /// When something last changed that they are to know.
    at: u64,
}

/// A group of this device's user.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Own {
    pub id: TransferId,
    pub name: String,
    seq: u64,
    pub people: Vec<Member>,
}

/// Someone else's.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Theirs {
    pub id: TransferId,
    pub owner: PeerId,
    pub name: String,
    /// Everyone else.
    pub people: Vec<(PeerId, Option<String>)>,
    #[serde(flatten)]
    pub knows: Answers,
    /// Who was in it when the user joined, or was last told who's new.
    #[serde(default)]
    seen: Vec<PeerId>,
    /// When the user, or whoever asked them, last said something.
    at: u64,
}

/// Someone who isn't in a group any more, and doesn't know.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
struct Gone {
    id: TransferId,
    who: PeerId,
    seq: u64,
    at: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Book {
    pub own: Vec<Own>,
    pub theirs: Vec<Theirs>,
    gone: Vec<Gone>,
}

impl Member {
    fn agrees(&self) -> bool {
        self.knows.yes == Some(true)
    }
}

impl Own {
    /// Everyone's to know.
    fn changed(&mut self, seq: u64, now: u64) {
        self.seq = seq;
        self.people.iter_mut().for_each(|p| p.at = now);
    }
}

impl Theirs {
    /// Whether the user is in it, and doesn't know that this one is.
    pub fn is_new(&self, who: &PeerId) -> bool {
        self.knows.yes == Some(true) && !self.seen.contains(who)
    }

    fn newcomers(&mut self) -> Vec<PeerId> {
        let all = self.people.iter().map(|(who, _)| *who).collect();
        let seen = std::mem::replace(&mut self.seen, all);
        let new = self.seen.iter().filter(|who| !seen.contains(who));
        new.copied().collect()
    }
}

impl Book {
    /// As it was saved before this device was left out of a group's others.
    pub fn without(&mut self, me: &PeerId) {
        for g in &mut self.theirs {
            g.people.retain(|(who, _)| who != me);
        }
    }

    /// What the user, who made this group, knows of someone.
    fn maker(&self, id: TransferId, who: &PeerId) -> Maker {
        let g = self.own.iter().find(|g| g.id == id);
        let mut gone = self.gone.iter().filter(|g| g.id == id && g.who == *who);
        Maker {
            seq: g.map(|g| g.seq),
            one: g.and_then(|g| Some(g.people.iter().find(|p| p.peer == Some(*who))?.knows)),
            gone: gone.next().map(|g| g.seq),
        }
    }

    fn note(&self, id: TransferId, says: Says) -> Option<Note> {
        Some(match says {
            Says::Is(it) => {
                let g = self.own.iter().find(|g| g.id == id)?;
                let agreed = g.people.iter().filter(|p| p.agrees());
                Note::Is {
                    id,
                    name: g.name.clone(),
                    people: agreed
                        .filter_map(|p| Some((p.peer?, p.calls.clone())))
                        .collect(),
                    it,
                }
            }
            Says::Not(seq) => Note::Not { id, seq },
            Says::Said(it) => Note::Said { id, it, name: None },
            Says::Bye(seq) => Note::Bye { id, seq },
        })
    }

    /// What `from` said to `me`, and what to say to it. `known`: the user knows
    /// them.
    pub fn hear(
        &mut self,
        me: PeerId,
        from: PeerId,
        note: Note,
        known: bool,
        now: u64,
    ) -> Option<Note> {
        let (id, says) = match note {
            Note::Is {
                id,
                name,
                people,
                it,
            } => {
                let people = people.into_iter().filter(|(who, _)| *who != me);
                let is = (name, people.collect(), it);
                (id, self.hears_is(from, id, is, known, now))
            }
            Note::Not { id, seq } => {
                let theirs = |g: &Theirs| g.id == id && g.owner == from;
                let at = self.theirs.iter().position(theirs);
                let mut knows = at.map(|at| self.theirs[at].knows);
                let says = Answers::hears(&mut knows, Says::Not(seq));
                if let Some(at) = at.filter(|_| knows.is_none()) {
                    self.theirs.remove(at);
                }
                (id, says)
            }
            Note::Said { id, it, name } => (id, self.hears(from, id, Says::Said(it), name, now)),
            Note::Bye { id, seq } => (id, self.hears(from, id, Says::Bye(seq), None, now)),
        };
        self.note(id, says?)
    }

    /// Its maker says how it is.
    fn hears_is(
        &mut self,
        from: PeerId,
        id: TransferId,
        (name, people, is): (String, Vec<(PeerId, Option<String>)>, Is),
        known: bool,
        now: u64,
    ) -> Option<Says> {
        if self.own.iter().any(|g| g.id == id) || people.len() > MOST {
            return None;
        }
        let at = self.theirs.iter().position(|g| g.id == id);
        if at.is_some_and(|at| self.theirs[at].owner != from) {
            return None;
        }
        let was = at.map(|at| self.theirs[at].knows);
        let mut knows = was;
        let says = Answers::hears(&mut knows, Says::Is(is));
        let Some(knows) = knows.filter(|k| k.is_of(&is)) else {
            return says;
        };
        let at = at.or_else(|| {
            let open = |g: &&Theirs| g.knows.yes.is_none();
            let theirs = self.theirs.iter().filter(|g| g.owner == from).count();
            let room = known || self.theirs.iter().filter(open).count() < STRANGE;
            (theirs < MANY && room).then(|| {
                self.theirs.push(Theirs {
                    id,
                    owner: from,
                    name: String::new(),
                    people: Vec::new(),
                    knows,
                    seen: Vec::new(),
                    at: now,
                });
                self.theirs.len() - 1
            })
        })?;
        let g = &mut self.theirs[at];
        if knows.asked != g.knows.asked {
            g.at = now;
        }
        (g.knows, g.name) = (knows, called(&name));
        let people = people.into_iter();
        g.people = people
            .map(|(who, name)| (who, name.as_deref().map(called)))
            .collect();
        says
    }

    /// Someone says something of a group of the user's.
    fn hears(
        &mut self,
        from: PeerId,
        id: TransferId,
        says: Says,
        name: Option<String>,
        now: u64,
    ) -> Option<Says> {
        let mut it = self.maker(id, &from);
        let name = name.as_deref().map(called);
        let own = self.own.iter_mut().find(|g| g.id == id);
        let p = |p: &&mut Member| p.peer == Some(from);
        // They call themselves otherwise now, if that's not an old message.
        let renamed = own.and_then(|g| g.people.iter_mut().find(p)).filter(|p| {
            let counts = matches!(says, Says::Said(said) if p.knows.counts(&said));
            counts && name.is_some() && p.calls != name
        });
        let is_new = renamed.map(|p| p.calls = name).is_some();
        let says = it.hears(says, is_new, now);
        if let Some(g) = self.own.iter_mut().find(|g| g.id == id) {
            if let Some(seq) = it.seq.filter(|seq| *seq != g.seq) {
                g.changed(seq, now);
            }
            if let Some((p, knows)) = g.people.iter_mut().find(p).zip(it.one) {
                p.knows = knows;
            }
        }
        if it.gone.is_none() {
            self.gone.retain(|g| !(g.id == id && g.who == from));
        }
        says
    }

    /// Someone's there: all that's between them and the user, whether they've
    /// heard it or not. They may have lost it.
    pub fn greet(&self, who: PeerId) -> Vec<Note> {
        let own = self.between().filter(|(_, p, _)| *p == who);
        let own = own.filter_map(|(id, ..)| self.note(id, self.maker(id, &who).says()?));
        let theirs = self.theirs.iter().filter(|g| g.owner == who);
        let theirs = theirs.filter_map(|g| self.note(g.id, g.knows.says()?));
        own.chain(theirs).collect()
    }

    /// Everyone who's in a group of the user's, or doesn't know that they aren't
    /// any more, and when that changed.
    fn between(&self) -> impl Iterator<Item = (TransferId, PeerId, u64)> + '_ {
        let own = self.own.iter().flat_map(|g| {
            let people = g.people.iter();
            people.filter_map(|p| Some((g.id, p.peer?, p.at)))
        });
        own.chain(self.gone.iter().map(|g| (g.id, g.who, g.at)))
    }

    /// What someone hasn't heard, as far as is known.
    pub fn unheard(&self, now: u64) -> Vec<(PeerId, Note)> {
        let own = self.between().filter(|(.., at)| lately(*at, now));
        let own = own.filter_map(|(id, who, _)| {
            let it = self.maker(id, &who);
            Some((who, self.note(id, it.says().filter(|_| it.waits())?)?))
        });
        let theirs = self.theirs.iter();
        let theirs = theirs.filter(|g| g.knows.waits() && lately(g.at, now));
        own.chain(theirs.filter_map(|g| Some((g.owner, self.note(g.id, g.knows.says()?)?))))
            .collect()
    }

    /// Those who agreed with each other to pass on what they're sent.
    pub fn together(&self, me: PeerId) -> Vec<HashSet<PeerId>> {
        let own = self.own.iter().map(|g| {
            let agreed = g.people.iter().filter(|p| p.agrees());
            let agreed = agreed.filter_map(|p| p.peer);
            agreed.chain([me]).collect()
        });
        let theirs = self.theirs.iter().filter(|g| g.knows.yes == Some(true));
        let theirs = theirs.map(|g| {
            let all = g.people.iter().map(|p| p.0);
            all.chain([me, g.owner]).collect()
        });
        own.chain(theirs).collect()
    }

    /// The user wanted to be in a group with them.
    pub fn has(&self, who: &PeerId) -> bool {
        let agreed = |g: &Theirs| g.knows.yes == Some(true) && g.owner == *who;
        let mut own = self.own.iter().flat_map(|g| &g.people);
        own.any(|p| p.peer == Some(*who)) || self.theirs.iter().any(agreed)
    }

    pub fn make(&mut self, id: TransferId, name: &str) {
        self.own.push(Own {
            id,
            name: called(name),
            seq: 1,
            people: Vec::new(),
        });
    }

    /// Whether there's room for all of them.
    pub fn change(
        &mut self,
        id: TransferId,
        name: Option<&str>,
        add: Vec<String>,
        remove: &[String],
        now: u64,
    ) -> bool {
        let was = self.clone();
        let Some(g) = self.own.iter_mut().find(|g| g.id == id) else {
            return false;
        };
        g.changed(next(g.seq, now), now);
        if let Some(name) = name {
            g.name = called(name);
        }
        let (gone, stay) = (g.people.drain(..)).partition(|p| remove.contains(&p.to));
        g.people = stay;
        for to in add {
            let at = g.people.iter().position(|p| p.to == to);
            let knows = Asked::again(at.map(|at| g.people[at].knows), g.seq);
            let peer = to.parse().ok();
            self.gone.retain(|g| g.id != id || Some(g.who) != peer);
            match at {
                Some(at) => g.people[at].knows = knows,
                None => g.people.push(Member {
                    to,
                    peer,
                    calls: None,
                    knows,
                    at: now,
                }),
            }
        }
        if g.people.len() > MOST {
            *self = was;
            return false;
        }
        let seq = g.seq;
        self.leave_out(id, seq, gone, now);
        true
    }

    fn leave_out(&mut self, id: TransferId, seq: u64, people: Vec<Member>, at: u64) {
        let gone = people.iter().filter_map(|p| {
            Some(Gone {
                id,
                who: p.peer?,
                seq,
                at,
            })
        });
        self.gone.extend(gone);
        // Nobody tells them any more.
        self.gone.retain(|g| lately(g.at, at));
    }

    /// The user wants to be in it, or doesn't.
    pub fn answer(&mut self, id: TransferId, yes: bool, now: u64) {
        let g = self.theirs.iter_mut().find(|g| g.id == id);
        if let Some(g) = g.filter(|g| g.knows.yes != Some(yes)) {
            g.knows.answer(yes);
            g.at = now;
            g.newcomers();
        }
    }

    /// Who's in someone else's group without its user knowing. Now they do.
    pub fn newcomers(&mut self, id: TransferId) -> Vec<PeerId> {
        let g = self.theirs.iter_mut().find(|g| g.id == id);
        g.map_or(Vec::new(), Theirs::newcomers)
    }

    /// The user was told that these are in it.
    pub fn seen(&mut self, id: TransferId, who: &[PeerId]) {
        if let Some(g) = self.theirs.iter_mut().find(|g| g.id == id) {
            let people = g.people.iter().map(|(p, _)| *p);
            let there = |p: &PeerId| who.contains(p) || g.seen.contains(p);
            g.seen = people.filter(there).collect();
        }
    }

    /// There's no such group any more.
    pub fn end(&mut self, id: TransferId, now: u64) {
        if let Some(at) = self.own.iter().position(|g| g.id == id) {
            let g = self.own.remove(at);
            self.leave_out(id, next(g.seq, now), g.people, now);
        }
    }
}

/// Whether someone's still looked for because of what happened then.
fn lately(at: u64, now: u64) -> bool {
    at.saturating_add(LONG) > now
}

/// A name that others gave, or are told.
pub(super) fn called(name: &str) -> String {
    let mut room = 100;
    let fits = |c: &char| {
        room -= c.len_utf8() as i32;
        room >= 0
    };
    let name = name.trim().chars().filter(|c| !hidden(*c));
    name.take(64).take_while(fits).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::Identity;
    use std::sync::LazyLock;

    const N: usize = 3;
    const G: TransferId = TransferId([1; 16]);
    fn key(i: usize) -> PeerId {
        static ALL: LazyLock<[PeerId; N]> =
            LazyLock::new(|| [1, 2, 3].map(|n| Identity::from_seed([n; 32]).peer_id()));
        ALL[i]
    }

    /// Every other message gets lost, until nobody has anything to say.
    fn settle(books: &mut [Book; N]) {
        deliver(books, Vec::new(), 0, |n| n % 2 == 0);
    }

    fn deliver(
        books: &mut [Book; N],
        mut way: Vec<(PeerId, PeerId, Note)>,
        now: u64,
        comes: impl Fn(usize) -> bool,
    ) {
        for n in 0..100 {
            for (i, book) in books.iter().enumerate() {
                let said = book.unheard(now).into_iter();
                way.extend(said.map(|(to, note)| (key(i), to, note)));
            }
            if way.is_empty() {
                return;
            }
            for (i, (from, to, note)) in std::mem::take(&mut way).into_iter().enumerate() {
                let book = (0..N).find(|b| key(*b) == to).filter(|_| comes(n + i));
                let said = book.and_then(|b| books[b].hear(to, from, note, true, now));
                way.extend(said.map(|note| (to, from, note)));
            }
        }
        panic!("they never stop: {books:?}");
    }

    #[test]
    fn everyone_knows_the_same_in_the_end() {
        let mut books = [(); N].map(|()| Book::default());
        let who = [1, 2].map(|i| key(i).to_string());
        let knows = |book: &Book| -> Vec<PeerId> {
            let all = book.theirs.iter().flat_map(|g| &g.people);
            all.map(|p| p.0).collect()
        };
        books[0].make(G, "G");
        assert!(books[0].change(G, None, who.to_vec(), &[], 0));
        settle(&mut books);
        assert_eq!(books[1].theirs[0].knows.yes, None);
        for (i, yes) in [(1, true), (2, false)] {
            books[i].answer(G, yes, 0);
        }
        settle(&mut books);
        assert_eq!(knows(&books[1]), []);
        books[2].answer(G, true, 0);
        settle(&mut books);
        assert_eq!(knows(&books[1]), [key(2)]);
        assert_eq!(knows(&books[2]), [key(1)]);
        assert!(books[0].change(G, None, vec![], &who[..1], 0));
        settle(&mut books);
        assert!(books[1].theirs.is_empty());
        assert_eq!(knows(&books[2]), []);
        books[0].end(G, 0);
        settle(&mut books);
        assert!(books[2].theirs.is_empty());
    }

    /// An older state of a device, from a backup, learns what happened since.
    #[test]
    fn a_backup_hears_what_it_lacks() {
        let mut books = [(); N].map(|()| Book::default());
        let to = |i| vec![key(i).to_string()];
        let settle = |books: &mut _, there, now| deliver(books, there, now, |_| true);
        books[0].make(G, "G");
        assert!(books[0].change(G, None, to(1), &[], 10));
        settle(&mut books, vec![], 10);
        books[1].answer(G, true, 11);
        settle(&mut books, vec![], 11);
        let old = books.clone();
        books[1].answer(G, false, 12);
        assert!(books[0].change(G, Some("H"), to(2), &[], 13));
        settle(&mut books, vec![], 13);
        for back in [0, 1] {
            let mut books = books.clone();
            books[back] = old[back].clone();
            let mut there = Vec::new();
            for (a, b) in [(0, 1), (1, 0), (0, 2), (2, 0)] {
                let said = books[a].greet(key(b)).into_iter();
                there.extend(said.map(|n| (key(a), key(b), n)));
            }
            settle(&mut books, there, 20);
            let (own, theirs) = (&books[0].own[0], &books[1].theirs[0]);
            assert_eq!(own.people[0].knows.yes, theirs.knows.yes);
            // Who was let in after the backup isn't in it.
            assert_eq!(own.people.len(), books[2].theirs.len() + 1);
        }
    }

    /// Whoever's let in later isn't sent anything before the user was told.
    #[test]
    fn who_comes_later_is_new() {
        let key = |n: usize| Identity::from_seed([n as u8; 32]).peer_id();
        let (me, mut book, mut seq) = (key(0), Book::default(), 0);
        let mut is = |book: &mut Book, people: &[usize]| {
            seq += 1;
            let people = people.iter().map(|i| (key(*i), None)).collect();
            let it = Is {
                seq,
                asked: 1,
                heard: 0,
                yes: None,
            };
            let is = Note::Is {
                id: G,
                name: "G".into(),
                people,
                it,
            };
            book.hear(me, key(9), is, true, 0);
        };
        is(&mut book, &[1]);
        book.answer(G, true, 0);
        is(&mut book, &[0, 1]);
        assert_eq!(book.newcomers(G), []);
        is(&mut book, &[0, 1, 2]);
        assert_eq!(book.newcomers(G), [key(2)]);
        assert_eq!(book.newcomers(G), []);
        is(&mut book, &[0, 3, 1]);
        assert_eq!(book.newcomers(G), [key(3)]);
        is(&mut book, &[0, 1, 2]);
        assert_eq!(book.newcomers(G), [key(2)]);
    }

    #[test]
    fn nobody_can_fill_it_up() {
        let mut book = Book::default();
        for n in 0..500u32 {
            let is = Note::Is {
                id: TransferId([n as u8, (n >> 8) as u8].repeat(8).try_into().unwrap()),
                name: "\u{1f600}\n".repeat(500),
                people: Vec::new(),
                it: Is {
                    seq: 1,
                    asked: 1,
                    heard: 0,
                    yes: None,
                },
            };
            let (stranger, friend) = (key(1), key(2));
            let from = if n % 2 == 0 { stranger } else { friend };
            book.hear(key(0), from, is, from == friend, 0);
        }
        let of = |i| book.theirs.iter().filter(|g| g.owner == key(i)).count();
        assert_eq!(of(2), MANY);
        assert!(of(1) <= STRANGE);
        assert!(book.theirs.iter().all(|g| g.name.len() <= 100));
    }
}
