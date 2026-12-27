//! Who's in which group, and who knows that.
//!
//! A group is its maker's: only their device says who's in it. Everyone else
//! says of themselves whether they want to be. Both say what they have to until
//! the other one has heard it, so whatever's lost, and whoever was away, in the
//! end it's the same for both.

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

/// What the devices say to each other.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Note {
    /// Its maker: this is how it is.
    Is {
        id: TransferId,
        name: String,
        /// Greater with each change.
        seq: u64,
        /// Everyone who wants to be in it, with the name they gave.
        people: Vec<(PeerId, Option<String>)>,
        /// Which time you were asked, and what you said last that was heard.
        asked: u64,
        heard: u64,
        yes: Option<bool>,
    },
    /// Its maker: since this change you aren't in it, or there's no such group.
    Not { id: TransferId, seq: Option<u64> },
    /// To its maker: I know of this change, and want to be in it, or don't. Or
    /// the user wasn't there yet.
    Said {
        id: TransferId,
        seq: u64,
        asked: u64,
        /// Greater with each answer, and which of them you've heard.
        n: u64,
        heard: u64,
        yes: Option<bool>,
        #[serde(default)]
        name: Option<String>,
    },
    /// To its maker: I know that I'm not in it, since then.
    Bye { id: TransferId, seq: Option<u64> },
}

/// Someone in a group of this device's user.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Member {
    /// What `send` takes, and the device, if that's one.
    pub to: String,
    pub peer: Option<PeerId>,
    /// What they call themselves.
    pub calls: Option<String>,
    /// They pass on what's sent to the group.
    pub yes: Option<bool>,
    /// The change with which they were asked, and their last answer.
    asked: u64,
    n: u64,
    /// The last change they know of.
    got: u64,
    /// When something last changed that they are to know.
    at: u64,
}

/// A group of this device's user.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Own {
    pub id: TransferId,
    pub me: PeerId,
    pub name: String,
    seq: u64,
    pub people: Vec<Member>,
}

/// Someone else's.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub(super) struct Theirs {
    pub id: TransferId,
    pub me: PeerId,
    pub owner: PeerId,
    pub name: String,
    seq: u64,
    pub people: Vec<(PeerId, Option<String>)>,
    asked: u64,
    n: u64,
    /// With a no it's only here until its maker knows, and so that the user
    /// isn't asked the same twice.
    pub yes: Option<bool>,
    heard: u64,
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
    me: PeerId,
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
    fn new(to: String, asked: u64, at: u64) -> Self {
        Self {
            peer: to.parse().ok(),
            to,
            calls: None,
            yes: None,
            asked,
            n: 0,
            got: 0,
            at,
        }
    }

    /// There's something they don't know. Who doesn't want to be in it needn't.
    fn waits(&self, seq: u64) -> bool {
        self.got < seq && self.yes != Some(false)
    }

    /// Whether they said yes before they said no.
    pub fn left(&self) -> bool {
        self.yes == Some(false) && self.n > 1
    }

    /// They haven't heard of it at all.
    pub fn unheard(&self) -> bool {
        self.got == 0
    }
}

impl Own {
    /// Everyone's to know.
    fn changed(&mut self, now: u64) {
        self.seq += 1;
        self.people.iter_mut().for_each(|p| p.at = now);
    }

    fn is(&self, to: &Member) -> Note {
        let agreed = self.people.iter().filter(|p| p.yes == Some(true));
        Note::Is {
            id: self.id,
            name: self.name.clone(),
            seq: self.seq,
            people: agreed
                .filter_map(|p| Some((p.peer?, p.calls.clone())))
                .collect(),
            asked: to.asked,
            heard: to.n,
            yes: to.yes,
        }
    }
}

impl Theirs {
    /// Whether the user is in it, and doesn't know that this one is.
    pub fn is_new(&self, who: &PeerId) -> bool {
        self.yes == Some(true) && !self.seen.contains(who)
    }

    fn newcomers(&mut self) -> Vec<PeerId> {
        let all = self.people.iter().map(|(who, _)| *who);
        let all = all.filter(|who| *who != self.me).collect();
        let seen = std::mem::replace(&mut self.seen, all);
        let new = self.seen.iter().filter(|who| !seen.contains(who));
        new.copied().collect()
    }

    fn said(&self) -> Note {
        Note::Said {
            id: self.id,
            seq: self.seq,
            asked: self.asked,
            n: self.n,
            heard: self.heard,
            yes: self.yes,
            name: None,
        }
    }

    fn waits(&self) -> bool {
        self.n > self.heard
    }
}

impl Gone {
    fn not(&self) -> Note {
        Note::Not {
            id: self.id,
            seq: Some(self.seq),
        }
    }
}

impl Book {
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
        match note {
            Note::Is {
                id,
                name,
                seq,
                people,
                asked,
                heard,
                yes,
            } => {
                if self.own.iter().any(|g| g.id == id) {
                    return None;
                }
                let there = |g: &Theirs| g.id == id && g.me == me;
                let at = self.theirs.iter().position(there);
                let at = at.or_else(|| {
                    let open = |g: &&Theirs| g.yes.is_none();
                    let theirs = self.theirs.iter().filter(|g| g.owner == from).count();
                    let room = known || self.theirs.iter().filter(open).count() < STRANGE;
                    (theirs < MANY && room && people.len() <= MOST).then(|| {
                        self.theirs.push(Theirs {
                            id,
                            me,
                            owner: from,
                            name: String::new(),
                            seq: 0,
                            people: Vec::new(),
                            asked: 0,
                            n: 0,
                            yes: None,
                            heard: 0,
                            seen: Vec::new(),
                            at: now,
                        });
                        self.theirs.len() - 1
                    })
                })?;
                let g = &mut self.theirs[at];
                if g.owner != from || (asked, seq) < (g.asked, g.seq) || people.len() > MOST {
                    return None;
                }
                if asked > g.asked {
                    (g.asked, g.n, g.heard, g.yes, g.at) = (asked, 0, 0, None, now);
                }
                (g.name, g.seq, g.people) = (called(&name), seq, people);
                for (_, name) in &mut g.people {
                    *name = name.as_deref().map(called);
                }
                if heard > g.n || heard == g.n && yes != g.yes {
                    // What this device said there before is lost here.
                    g.n = heard + 1;
                }
                g.heard = g.heard.max(heard);
                Some(g.said())
            }
            Note::Not { id, seq } => {
                let theirs = |g: &Theirs| g.id == id && g.me == me && g.owner == from;
                // Unless they were asked again since.
                let still = |g: &Theirs| seq.is_none_or(|seq| seq >= g.asked);
                self.theirs.retain(|g| !(theirs(g) && still(g)));
                Some(Note::Bye { id, seq })
            }
            Note::Said {
                id,
                seq,
                asked,
                n,
                heard,
                yes,
                name,
            } => {
                let no = |seq| Some(Note::Not { id, seq });
                let Some(g) = self.own.iter_mut().find(|g| g.id == id && g.me == me) else {
                    return no(None);
                };
                let whole = g.seq;
                let theirs = |p: &Member| p.peer == Some(from);
                let Some(at) = g.people.iter().position(theirs) else {
                    return no(Some(whole));
                };
                let p = &mut g.people[at];
                if asked == p.asked {
                    let was = (p.yes == Some(true)).then(|| p.calls.clone());
                    if n >= p.n {
                        p.calls = name.as_deref().map(called).or(p.calls.take());
                    }
                    p.got = p.got.max(seq.min(whole));
                    let news = n > p.n;
                    if news {
                        (p.yes, p.n) = (yes, n);
                    }
                    let known = !news && (seq, n, heard) == (whole, p.n, n);
                    if was != (p.yes == Some(true)).then(|| p.calls.clone()) {
                        g.changed(now);
                    } else if known {
                        return None;
                    }
                }
                Some(g.is(&g.people[at]))
            }
            Note::Bye { id, seq } => {
                let theirs = |g: &Gone| g.id == id && g.me == me && g.who == from;
                let since = |g: &Gone| seq.is_none_or(|seq| seq >= g.seq);
                self.gone.retain(|g| !(theirs(g) && since(g)));
                let mut own = self.own.iter_mut().filter(|g| g.id == id && g.me == me);
                let mut people = own.by_ref().flat_map(|g| &mut g.people);
                // Asked once more meanwhile.
                if let Some(p) = people.find(|p| p.peer == Some(from)) {
                    p.got = 0;
                }
                None
            }
        }
    }

    /// Someone's there: all that's between them and `me`, whether they've heard
    /// it or not. They may have lost it.
    pub fn greet(&self, me: PeerId, who: PeerId) -> Vec<Note> {
        let own = self.own.iter().filter(|g| g.me == me);
        let own = own.flat_map(|g| {
            let theirs = |p: &&Member| p.peer == Some(who) && p.yes != Some(false);
            g.people.iter().filter(theirs).map(|p| g.is(p))
        });
        let theirs = self.theirs.iter().filter(|g| g.me == me && g.owner == who);
        let theirs = theirs.filter(|g| g.yes != Some(false) || g.waits());
        let gone = self.gone.iter().filter(|g| g.me == me && g.who == who);
        let gone = gone.map(Gone::not);
        own.chain(theirs.map(Theirs::said)).chain(gone).collect()
    }

    /// What someone hasn't heard, as far as `me` knows.
    pub fn unheard(&self, me: PeerId, now: u64) -> Vec<(PeerId, Note)> {
        let own = self.own.iter().filter(|g| g.me == me);
        let own = own.flat_map(|g| {
            let waits = g
                .people
                .iter()
                .filter(|p| p.waits(g.seq) && lately(p.at, now));
            waits.filter_map(|p| Some((p.peer?, g.is(p))))
        });
        let theirs = self.theirs.iter().filter(|g| g.me == me);
        let theirs = theirs.filter(|g| g.waits() && lately(g.at, now));
        let gone = self.gone.iter().filter(|g| g.me == me && lately(g.at, now));
        own.chain(theirs.map(|g| (g.owner, g.said())))
            .chain(gone.map(|g| (g.who, g.not())))
            .collect()
    }

    /// Those who agreed with each other to pass on what they're sent.
    pub fn together(&self) -> Vec<HashSet<PeerId>> {
        let own = self.own.iter().map(|g| {
            let agreed = g.people.iter().filter(|p| p.yes == Some(true));
            let agreed = agreed.filter_map(|p| p.peer);
            agreed.chain([g.me]).collect()
        });
        let theirs = self.theirs.iter().filter(|g| g.yes == Some(true));
        let theirs = theirs.map(|g| {
            let all = g.people.iter().map(|p| p.0);
            all.chain([g.me, g.owner]).collect()
        });
        own.chain(theirs).collect()
    }

    /// The user wanted to be in a group with them.
    pub fn has(&self, who: &PeerId) -> bool {
        let agreed = |g: &Theirs| g.yes == Some(true) && g.owner == *who;
        let mut own = self.own.iter().flat_map(|g| &g.people);
        own.any(|p| p.peer == Some(*who)) || self.theirs.iter().any(agreed)
    }

    pub fn make(&mut self, id: TransferId, me: PeerId, name: &str) {
        self.own.push(Own {
            id,
            me,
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
        let Some(g) = self.own.iter_mut().find(|g| g.id == id) else {
            return false;
        };
        let was = g.clone();
        g.changed(now);
        if let Some(name) = name {
            g.name = called(name);
        }
        let (gone, stay) = (g.people.drain(..)).partition(|p| remove.contains(&p.to));
        g.people = stay;
        for to in add {
            let new = Member::new(to, g.seq, now);
            self.gone.retain(|g| g.id != id || Some(g.who) != new.peer);
            // Who said no is asked once more.
            match g.people.iter_mut().find(|p| p.to == new.to) {
                Some(p) if p.yes == Some(false) => *p = new,
                Some(_) => {}
                None => g.people.push(new),
            }
        }
        if g.people.len() > MOST {
            *g = was;
            return false;
        }
        let (me, seq) = (g.me, g.seq);
        self.leave_out(id, me, seq, gone, now);
        true
    }

    fn leave_out(&mut self, id: TransferId, me: PeerId, seq: u64, people: Vec<Member>, at: u64) {
        let gone = people.iter().filter_map(|p| {
            Some(Gone {
                id,
                me,
                who: p.peer?,
                seq,
                at,
            })
        });
        self.gone.extend(gone);
        // Nobody tells them any more.
        self.gone.retain(|g| lately(g.at, at));
    }

    /// The user wants to be in it, or doesn't: as this one of their identities,
    /// if more than one was asked.
    pub fn answer(&mut self, id: TransferId, me: Option<PeerId>, yes: bool, now: u64) {
        let theirs = |g: &&mut Theirs| g.id == id && me.is_none_or(|me| me == g.me);
        let g = self.theirs.iter_mut().find(theirs);
        if let Some(g) = g.filter(|g| g.yes != Some(yes)) {
            (g.yes, g.n, g.at) = (Some(yes), g.n + 1, now);
            g.newcomers();
        }
    }

    /// Who's in someone else's group without its user knowing. Now they do.
    pub fn newcomers(&mut self, id: TransferId, me: PeerId) -> Vec<PeerId> {
        let mut theirs = self.theirs.iter_mut();
        let g = theirs.find(|g| g.id == id && g.me == me);
        g.map_or(Vec::new(), Theirs::newcomers)
    }

    /// The user was told that these are in it.
    pub fn seen(&mut self, id: TransferId, me: Option<PeerId>, who: &[PeerId]) {
        let theirs = |g: &&mut Theirs| g.id == id && me.is_none_or(|me| me == g.me);
        for g in self.theirs.iter_mut().filter(theirs) {
            let people = g.people.iter().map(|(p, _)| *p);
            let there = |p: &PeerId| who.contains(p) || g.seen.contains(p);
            g.seen = people.filter(there).collect();
        }
    }

    /// There's no such group any more.
    pub fn end(&mut self, id: TransferId, now: u64) {
        if let Some(at) = self.own.iter().position(|g| g.id == id) {
            let g = self.own.remove(at);
            self.leave_out(id, g.me, g.seq + 1, g.people, now);
        }
    }

    /// Nobody's any more who isn't one of `mine`.
    pub fn only(&mut self, mine: impl Fn(&PeerId) -> bool) {
        self.own.retain(|g| mine(&g.me));
        self.theirs.retain(|g| mine(&g.me));
        self.gone.retain(|g| mine(&g.me));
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
    use std::{
        collections::{BTreeSet, VecDeque},
        sync::LazyLock,
    };

    const N: usize = 3;
    const G: TransferId = TransferId([1; 16]);
    fn key(i: usize) -> PeerId {
        static ALL: LazyLock<[PeerId; N]> =
            LazyLock::new(|| [1, 2, 3].map(|n| Identity::from_seed([n; 32]).peer_id()));
        ALL[i]
    }

    /// The one who has the group, those who are asked, and what's on its way.
    #[derive(Clone, PartialEq, Eq, Hash)]
    struct World {
        books: Vec<Book>,
        way: BTreeSet<(usize, usize, Note)>,
        /// How often users may still do something.
        left: u32,
        /// Someone lost what they had, or something came twice or overtook what
        /// was said before it, or wasn't heard for a month: that may take until
        /// they meet again.
        odd: bool,
        now: u64,
    }

    impl World {
        fn hears(&mut self, (from, to, note): (usize, usize, Note)) {
            let said = self.books[to].hear(key(to), key(from), note, true, self.now);
            self.way.extend(said.map(|note| (to, from, note)));
        }

        fn says_what_is_unheard(&mut self) {
            for i in 0..self.books.len() {
                for (to, note) in self.books[i].unheard(key(i), self.now) {
                    let to = (0..N).find(|n| key(*n) == to).unwrap();
                    self.way.insert((i, to, note));
                }
            }
        }

        fn meets(&mut self, i: usize) {
            for (a, b) in [(0, i), (i, 0)] {
                let all = self.books[a].greet(key(a), key(b));
                self.way.extend(all.into_iter().map(|note| (a, b, note)));
            }
        }

        /// What users can do.
        fn users(&self) -> Vec<World> {
            let mut all = Vec::new();
            if self.left == 0 {
                return all;
            }
            let mut then = |does: &dyn Fn(&mut World)| {
                let mut next = self.clone();
                does(&mut next);
                next.left -= 1;
                all.push(next);
            };
            for i in 1..self.books.len() {
                let who = vec![key(i).to_string()];
                then(&|w| assert!(w.books[0].change(G, None, who.clone(), &[], w.now) || w.none()));
                then(&|w| assert!(w.books[0].change(G, None, vec![], &who, w.now) || w.none()));
                for yes in [true, false] {
                    then(&|w| w.books[i].answer(G, None, yes, w.now));
                }
                // It lost everything.
                then(&|w| (w.books[i], w.odd) = (Book::default(), true));
            }
            then(&|w| w.books[0].end(G, w.now));
            // A month goes by. Nobody looks any longer for those who didn't hear
            // something before that.
            then(&|w| {
                w.now += LONG;
                let mut all = w.books.iter().enumerate();
                let waits = |(i, b): (usize, &Book)| !b.unheard(key(i), w.now - LONG).is_empty();
                w.odd |= all.any(waits) || !w.way.is_empty();
            });
            all
        }

        fn none(&self) -> bool {
            self.books[0].own.is_empty()
        }

        /// Once everything arrives, all know the same.
        fn rests(&self) {
            let mut w = self.clone();
            (1..w.books.len()).for_each(|i| {
                if w.odd {
                    w.meets(i)
                }
            });
            for _ in 0..30 {
                w.says_what_is_unheard();
                let way = std::mem::take(&mut w.way);
                if way.is_empty() {
                    return w.agrees();
                }
                way.into_iter().for_each(|note| w.hears(note));
            }
            panic!("they never stop: {:?}", w.books);
        }

        fn agrees(&self) {
            let own = self.books[0].own.first();
            let agreed = |g: &Own| -> Vec<PeerId> {
                let some = g.people.iter().filter(|p| p.yes == Some(true));
                some.map(|p| p.peer.unwrap()).collect()
            };
            for (i, book) in self.books.iter().enumerate().skip(1) {
                let here = book.theirs.first();
                let there = own.and_then(|g| {
                    let me = g.people.iter().find(|p| p.peer == Some(key(i)));
                    Some((g, me?))
                });
                match (there, here) {
                    // A no only stays so that nobody's asked twice.
                    (None, here) => assert!(here.is_none_or(|t| t.yes == Some(false)), "{here:?}"),
                    (Some((_, p)), Some(t)) if p.yes == Some(false) => assert_eq!(t.yes, p.yes),
                    (Some((g, p)), Some(t)) => {
                        assert_eq!((p.yes, p.n, g.seq), (t.yes, t.n, t.seq));
                        let people: Vec<_> = t.people.iter().map(|p| p.0).collect();
                        assert_eq!(people, agreed(g));
                    }
                    // It said no, and lost that it did.
                    (Some((_, p)), None) => assert_eq!(p.yes, Some(false)),
                }
            }
        }
    }

    /// Ideally everyone knows the same in the end, whatever users do in
    /// between, whatever gets lost, comes twice, or overtakes something else:
    /// who's in it, and nobody who didn't say so.
    #[test]
    fn everyone_knows_the_same_in_the_end() {
        // How often users do something: with one more it takes minutes.
        let more = std::env::var("IDEAL_MORE").map_or(0, |n| n.parse().unwrap());
        for (people, left) in [(1, 3 + more), (2, 2 + more)] {
            let mut first = World {
                books: vec![Book::default(); 1 + people],
                way: BTreeSet::new(),
                left,
                odd: false,
                now: 0,
            };
            first.books[0].make(G, key(0), "G");
            let mut seen = HashSet::from([first.clone()]);
            let mut next = VecDeque::from([first]);
            while let Some(w) = next.pop_front() {
                w.rests();
                let mut then = w.users();
                for note in &w.way {
                    let mut lost = w.clone();
                    lost.way.remove(note);
                    // It may also come again.
                    let mut twice = w.clone();
                    twice.odd = true;
                    twice.hears(note.clone());
                    let mut once = lost.clone();
                    let same = |n: &&(usize, usize, Note)| (n.0, n.1) == (note.0, note.1);
                    once.odd |= once.way.iter().any(|n| same(&n));
                    once.hears(note.clone());
                    then.extend([lost, once, twice]);
                }
                let mut says = w.clone();
                says.says_what_is_unheard();
                then.push(says);
                for i in 1..w.books.len() {
                    let mut meet = w.clone();
                    meet.meets(i);
                    then.push(meet);
                }
                for w in then.into_iter().filter(|w| w.way.len() <= 3) {
                    if seen.insert(w.clone()) {
                        next.push_back(w);
                    }
                }
            }
            println!("{people}: {} states", seen.len());
        }
    }

    /// Two of the user's identities are asked about the same group.
    #[test]
    fn each_answers_for_itself() {
        let (mut maker, mut user) = (Book::default(), Book::default());
        maker.make(G, key(0), "G");
        let both = vec![key(1).to_string(), key(2).to_string()];
        assert!(maker.change(G, None, both, &[], 0));
        for (to, note) in maker.unheard(key(0), 0) {
            user.hear(to, key(0), note, true, 0);
        }
        user.answer(G, Some(key(1)), false, 0);
        user.answer(G, Some(key(2)), true, 0);
        let said = |i| user.theirs.iter().find(|g| g.me == key(i)).unwrap().yes;
        assert_eq!((said(1), said(2)), (Some(false), Some(true)));
    }

    /// Whoever's let in later isn't sent anything before the user was told.
    #[test]
    fn who_comes_later_is_new() {
        let key = |n: usize| Identity::from_seed([n as u8; 32]).peer_id();
        let (me, mut book, mut seq) = (key(0), Book::default(), 0);
        let mut is = |book: &mut Book, people: &[usize]| {
            seq += 1;
            let people = people.iter().map(|i| (key(*i), None)).collect();
            let is = Note::Is {
                id: G,
                name: "G".into(),
                seq,
                people,
                asked: 1,
                heard: 0,
                yes: None,
            };
            book.hear(me, key(9), is, true, 0);
        };
        is(&mut book, &[1]);
        book.answer(G, None, true, 0);
        is(&mut book, &[0, 1]);
        assert_eq!(book.newcomers(G, me), []);
        is(&mut book, &[0, 1, 2]);
        assert_eq!(book.newcomers(G, me), [key(2)]);
        assert_eq!(book.newcomers(G, me), []);
        is(&mut book, &[0, 3, 1]);
        assert_eq!(book.newcomers(G, me), [key(3)]);
        is(&mut book, &[0, 1, 2]);
        assert_eq!(book.newcomers(G, me), [key(2)]);
    }

    #[test]
    fn nobody_can_fill_it_up() {
        let mut book = Book::default();
        for n in 0..500u32 {
            let is = Note::Is {
                id: TransferId([n as u8, (n >> 8) as u8].repeat(8).try_into().unwrap()),
                name: "\u{1f600}\n".repeat(500),
                seq: 1,
                people: Vec::new(),
                asked: 1,
                heard: 0,
                yes: None,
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
