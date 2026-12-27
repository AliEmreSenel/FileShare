//! Groups: people who are sent the same at once, and pass on to each other what
//! they have, if they said yes to that. Who's in which one is in [`book`].

mod book;

use self::book::{Book, Note};
use crate::{module::BackendSlot, people::People};
use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, Node},
    manifest::{Share, TransferId},
    store::{now_secs, write_atomic},
    PeerId,
};
use fileshare_ipc::{
    codes,
    embedded::Who,
    protocol::{Group, GroupPerson, SendParams, Sent},
    IpcError, MethodHandler, Result,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

/// What changes at once is said at once.
const SOON: Duration = Duration::from_millis(200);
/// When to say again what someone who's there hasn't said they've heard: after so
/// long, then twice as long, and so on. Their FileShare may be too old for it.
const AGAIN: Duration = Duration::from_secs(60);
const SELDOM: Duration = Duration::from_secs(3600);
/// So much may someone change at once, and one more each time this has gone by:
/// it's saved, and others are told. What isn't heard is said [`AGAIN`].
const CHANGES: (u32, Duration) = (30, Duration::from_secs(2));
/// The same for those the user doesn't know and isn't in a group with.
const FEW: (u32, Duration) = (5, AGAIN);

/// What someone was told, and after how long they'll be told again, at when.
type Told = (Vec<Note>, Duration, Instant);

pub struct Groups {
    at: PathBuf,
    book: Mutex<Book>,
    /// Those of the user's identities that run.
    nodes: Mutex<HashMap<PeerId, Node>>,
    /// What was said lately, and wasn't heard as far as is known.
    said: Mutex<HashMap<(PeerId, PeerId), Told>>,
    /// Who changed something lately, as someone known or not, and when that's
    /// forgotten.
    changed: Mutex<HashMap<(PeerId, bool), Instant>>,
    news: watch::Sender<()>,
    backend: BackendSlot,
    people: Arc<People>,
}

impl Groups {
    pub fn open(state_dir: &Path, backend: BackendSlot, people: Arc<People>) -> Self {
        let at = state_dir.join("groups.json");
        let book = std::fs::read(&at).and_then(|b| Ok(serde_json::from_slice(&b)?));
        let book = book.unwrap_or_else(|e| {
            if e.kind() != std::io::ErrorKind::NotFound {
                let kept = at.with_extension("json.damaged");
                tracing::warn!("the groups can't be read ({e}), see {}", kept.display());
                let _ = std::fs::rename(&at, &kept);
            }
            Book::default()
        });
        Self {
            at,
            book: Mutex::new(book),
            nodes: Mutex::default(),
            said: Mutex::default(),
            changed: Mutex::default(),
            news: watch::Sender::new(()),
            backend,
            people,
        }
    }

    /// Those who agreed with each other to pass on what they're sent.
    pub fn together(&self) -> Vec<HashSet<PeerId>> {
        self.book.lock().unwrap().together()
    }

    fn change<T>(&self, change: impl FnOnce(&mut Book) -> T) -> Result<T> {
        self.change_if(change, || Ok(()))
    }

    /// What's changed is saved before anyone hears of it. If it `may` be.
    fn change_if<T>(
        &self,
        change: impl FnOnce(&mut Book) -> T,
        may: impl FnOnce() -> Result<()>,
    ) -> Result<T> {
        let mut book = self.book.lock().unwrap();
        let mut new = book.clone();
        let done = change(&mut new);
        if new == *book {
            return Ok(done);
        }
        may()?;
        write_atomic(&self.at, &serde_json::to_vec_pretty(&new)?)?;
        let together = new.together();
        let others = together != book.together();
        *book = new;
        let nodes: Vec<_> = self.nodes.lock().unwrap().values().cloned().collect();
        if let Some(node) = nodes.first().filter(|_| others) {
            node.policy().set_groups(together);
        }
        drop(book);
        for node in nodes.iter().filter(|_| others) {
            node.groups_changed();
        }
        if let Some(node) = nodes.first() {
            node.tell(Event::GroupsChanged);
        }
        self.news.send_replace(());
        Ok(done)
    }

    /// Identities that aren't the user's any more aren't in a group either.
    pub fn only(&self, mine: impl Fn(&PeerId) -> bool) -> Result<()> {
        self.change(|book| book.only(mine))
    }

    /// As one of the identities: say what others don't know, and hear them.
    pub async fn run(self: Arc<Self>, node: Node, mut shut: watch::Receiver<bool>) {
        let me = node.peer_id();
        let mut heard = node.signals().listen();
        let mut news = self.news.subscribe();
        self.nodes.lock().unwrap().insert(me, node.clone());
        loop {
            let again = self.say(&node);
            let again = async {
                match again {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = shut.changed() => break,
                _ = again => {}
                Ok(()) = news.changed() => tokio::time::sleep(SOON).await,
                said = heard.recv() => match said {
                    Some((from, what)) => self.hear(&node, from, what),
                    None => break,
                },
            }
        }
        self.nodes.lock().unwrap().remove(&me);
    }

    fn tell(node: &Node, to: PeerId, mut note: Note) {
        if let Note::Said { name, .. } = &mut note {
            *name = node.display_name();
        }
        // If they're gone, they hear it when they're back.
        let _ = node.signals().say(to, json!({ "group": note }));
    }

    /// Tell those who are there what they don't know, and look for the others.
    /// When to do it again, if someone doesn't answer.
    fn say(&self, node: &Node) -> Option<Instant> {
        let (me, now) = (node.peer_id(), Instant::now());
        let mut all = HashMap::<PeerId, Vec<Note>>::new();
        for (to, note) in self.book.lock().unwrap().unheard(me, now_secs()) {
            all.entry(to).or_default().push(note);
        }
        node.want(all.keys().copied().collect());
        let mut said = self.said.lock().unwrap();
        said.retain(|(as_me, to), _| *as_me != me || all.contains_key(to));
        let mut again = None;
        for (to, notes) in all.into_iter().filter(|(to, _)| node.is_connected(to)) {
            let was = said.get(&(me, to)).filter(|(what, ..)| *what == notes);
            let at = match was {
                Some((_, _, at)) if *at > now => *at,
                was => {
                    let pause = was.map_or(AGAIN, |(_, pause, _)| (*pause * 2).min(SELDOM));
                    notes.iter().for_each(|n| Self::tell(node, to, n.clone()));
                    said.insert((me, to), (notes, pause, now + pause));
                    now + pause
                }
            };
            again = Some(again.map_or(at, |a: Instant| a.min(at)));
        }
        again
    }

    fn hear(&self, node: &Node, from: PeerId, what: Value) {
        let me = node.peer_id();
        // They're there.
        if what.is_null() {
            let all = self.book.lock().unwrap().greet(me, from);
            return all.into_iter().for_each(|n| Self::tell(node, from, n));
        }
        let note = what.get("group").cloned();
        let Some(Ok(note)) = note.map(serde_json::from_value::<Note>) else {
            return;
        };
        let known = node.signals().knows(&from);
        let hear = |book: &mut Book| book.hear(me, from, note, known, now_secs());
        let known = known || self.book.lock().unwrap().has(&from);
        match self.change_if(hear, || self.may_change(from, known)) {
            Ok(reply) => reply.into_iter().for_each(|n| Self::tell(node, from, n)),
            // They say it again.
            Err(e) => tracing::warn!("what's new of a group isn't saved: {e}"),
        }
    }

    /// Not as often as a device can say something new.
    fn may_change(&self, who: PeerId, known: bool) -> Result<()> {
        let (most, each) = if known { CHANGES } else { FEW };
        let (mut all, now) = (self.changed.lock().unwrap(), Instant::now());
        all.retain(|_, at| *at > now);
        let at = all.entry((who, known)).or_insert(now);
        if *at > now + each * (most - 1) {
            return Err(IpcError::Protocol(format!("{who} changes too much")));
        }
        *at += each;
        Ok(())
    }

    /// The user doesn't want to hear of them, or send them anything.
    fn is_blocked(&self, who: &PeerId) -> bool {
        let nodes = self.nodes.lock().unwrap();
        nodes.values().next().is_some_and(|n| n.is_blocked(who))
    }

    fn list(&self) -> Vec<Group> {
        let book = self.book.lock().unwrap();
        let nodes = self.nodes.lock().unwrap().clone();
        let called = |to: &str, calls: &str| match (to.parse(), nodes.values().next()) {
            (Ok(peer), Some(node)) => node.name_for(&peer, calls),
            _ => Some(calls.to_string()),
        };
        let person = |to: String, calls: &Option<String>, shares, unheard| GroupPerson {
            name: {
                let calls = calls.as_deref().and_then(|calls| called(&to, calls));
                self.people.name(&to, calls.as_deref()).or(calls)
            },
            to,
            shares,
            left: false,
            unheard,
            new: false,
        };
        // Only if more than one of the user's identities is in it they're told
        // apart.
        let to = |id: &TransferId, me: &PeerId| {
            let own = book.own.iter().filter(|g| g.id == *id);
            match own.count() + book.theirs.iter().filter(|g| g.id == *id).count() {
                0 | 1 => format!("{}{id}", Group::SCHEME),
                _ => format!("{}{id}/{me}", Group::SCHEME),
            }
        };
        let own = book.own.iter().map(|g| Group {
            to: to(&g.id, &g.me),
            name: g.name.clone(),
            me: g.me,
            owner: None,
            asks: false,
            people: (g.people.iter())
                .map(|p| {
                    let unheard = p.peer.is_some() && p.unheard();
                    GroupPerson {
                        left: p.left(),
                        ..person(p.to.clone(), &p.calls, p.yes, unheard)
                    }
                })
                .collect(),
        });
        let theirs = book.theirs.iter().filter(|g| match g.yes {
            None => !self.is_blocked(&g.owner),
            yes => yes == Some(true),
        });
        let theirs = theirs.map(|g| {
            let calls = nodes.get(&g.me).and_then(|n| n.shown_name(&g.owner));
            let people = g.people.iter().filter(|p| p.0 != g.me);
            Group {
                to: to(&g.id, &g.me),
                name: g.name.clone(),
                me: g.me,
                owner: Some(person(g.owner.to_string(), &calls, Some(true), false)),
                asks: g.yes.is_none(),
                people: people
                    .map(|(p, calls)| GroupPerson {
                        // Who's blocked isn't sent anything.
                        new: g.is_new(p) && !self.is_blocked(p),
                        ..person(p.to_string(), calls, Some(true), false)
                    })
                    .collect(),
            }
        });
        own.chain(theirs).collect()
    }

    /// The same for everyone in it, each as someone of their own: so whoever's
    /// away, or doesn't want it, holds up nobody. Whoever's blocked isn't sent
    /// it, and the others don't take them for one of them.
    async fn send(&self, p: SendParams) -> Result<Vec<Sent>> {
        // It may be there for several of the user's identities by now.
        let is = |g: &Group| {
            let rest = g.to.strip_prefix(&p.to).filter(|_| !g.asks);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        let mut all = self.list().into_iter().filter(is);
        let g = match (all.next(), all.next()) {
            (Some(g), None) => g,
            (Some(_), _) => return Err(wrong("Several of your identities are in this group.")),
            (None, _) => return Err(IpcError::NotFound("There's no such group.".into())),
        };
        drop(all);
        let new = g
            .id()
            .map(|id| self.change(|book| book.newcomers(id, g.me)));
        let new = new.transpose()?.unwrap_or_default();
        let maker = g.owner.as_ref().and_then(|p| p.name.clone());
        let mut people: Vec<_> = g.owner.into_iter().chain(g.people).collect();
        people.retain(|p| !p.to.parse().is_ok_and(|p| self.is_blocked(&p)));
        // Who made it can let in anyone, and this would be the first they get.
        let new = people
            .iter()
            .filter(|p| p.to.parse().is_ok_and(|p| new.contains(&p)));
        let new: Vec<_> = new.map(|p| p.name.as_deref().unwrap_or(&p.to)).collect();
        if !new.is_empty() {
            return Err(wrong(&format!(
                "Nothing was sent yet: {} added {} to {}. Send it again if they may have it too.",
                maker.as_deref().unwrap_or("someone"),
                new.join(", "),
                g.name
            )));
        }
        let shares = people.iter().filter(|p| p.shares == Some(true));
        let share = Share {
            id: TransferId::random(),
            with: shares.filter_map(|p| p.to.parse().ok()).collect(),
        };
        let backend = self.backend.get().and_then(|b| b.upgrade());
        let backend = backend.ok_or(IpcError::Closed)?;
        let (mut all, mut last) = (Vec::new(), None);
        for GroupPerson { to, name, .. } in people {
            let one = SendParams {
                to: to.clone(),
                from_identity: Some(g.me.to_string()),
                share: Some(share.clone()),
                ..p.clone()
            };
            let done = backend.send_as(one).await;
            all.push(Sent {
                to,
                name,
                id: done.as_ref().ok().copied(),
                error: done.as_ref().err().map(IpcError::to_string),
            });
            last = done.err().or(last);
        }
        match last {
            _ if all.is_empty() => Err(IpcError::InvalidParams("Nobody's in this group.".into())),
            Some(e) if all.iter().all(|s| s.id.is_none()) => Err(e),
            _ => Ok(all),
        }
    }
}

#[derive(Deserialize)]
struct Create {
    name: String,
    people: Vec<String>,
}

#[derive(Deserialize)]
struct Change {
    group: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

#[derive(Deserialize)]
struct Answer {
    group: String,
    yes: bool,
}

#[derive(Deserialize)]
struct Seen {
    group: String,
    people: Vec<PeerId>,
}

#[derive(Deserialize)]
struct Leave {
    group: String,
}

fn params<T: DeserializeOwned>(params: Value) -> Result<T> {
    serde_json::from_value(params).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

fn wrong(what: &str) -> IpcError {
    IpcError::InvalidParams(what.into())
}

#[async_trait]
impl MethodHandler for Groups {
    async fn call(&self, method: &str, p: Value) -> Result<Value> {
        // With which of the user's identities, if there are several.
        let id = |group: &str| -> Result<(TransferId, Option<PeerId>)> {
            let group = group.trim_start_matches(Group::SCHEME);
            let (id, me) = match group.split_once('/') {
                Some((id, me)) => (id.parse().ok(), Some(me.parse().ok())),
                None => (group.parse().ok(), None),
            };
            let there = id.zip(me.map_or(Some(None), |me| me.map(Some)));
            there.ok_or_else(|| wrong("There's no such group."))
        };
        let now = now_secs();
        self.people.look_again().await;
        match method {
            "groups.list" => return Ok(serde_json::to_value(self.list())?),
            "groups.send" => return Ok(serde_json::to_value(self.send(params(p)?).await?)?),
            "groups.create" => {
                let Create { name, people } = params(p)?;
                let people = self.reached(&people)?;
                named(&name)?;
                let backend = self.backend.get().and_then(|b| b.upgrade());
                let me = backend.ok_or(IpcError::Closed)?.status().await?.peer_id;
                let id = TransferId::random();
                let made = self.change(|book| {
                    let was = book.clone();
                    book.make(id, me, &name);
                    let room = book.change(id, None, people, &[], now);
                    if !room {
                        *book = was;
                    }
                    room
                });
                return match made? {
                    true => Ok(json!({ "to": format!("{}{id}", Group::SCHEME) })),
                    false => Err(full()),
                };
            }
            "groups.change" => {
                let c: Change = params(p)?;
                let ((id, _), add) = (id(&c.group)?, self.reached(&c.add)?);
                c.name.as_deref().map_or(Ok(()), named)?;
                let own = |book: &Book| book.own.iter().any(|g| g.id == id);
                if !own(&self.book.lock().unwrap()) {
                    return Err(wrong("Only who made a group can change it."));
                }
                let name = c.name.as_deref();
                if !self.change(|book| book.change(id, name, add, &c.remove, now))? {
                    return Err(full());
                }
            }
            "groups.answer" => {
                let Answer { group, yes } = params(p)?;
                let (id, me) = id(&group)?;
                self.change(|book| book.answer(id, me, yes, now))?;
            }
            "groups.seen" => {
                let Seen { group, people } = params(p)?;
                let (id, me) = id(&group)?;
                self.change(|book| book.seen(id, me, &people))?;
            }
            "groups.leave" => {
                let (id, me) = id(&params::<Leave>(p)?.group)?;
                self.change(|book| {
                    let own = book.own.iter().find(|g| g.id == id);
                    match own.is_some_and(|g| me.is_none_or(|me| me == g.me)) {
                        true => book.end(id, now),
                        false => book.answer(id, me, false, now),
                    }
                })?;
            }
            other => {
                return Err(IpcError::Rpc {
                    code: codes::METHOD_NOT_FOUND,
                    message: format!("unknown method {other:?}"),
                })
            }
        }
        Ok(true.into())
    }
}

fn full() -> IpcError {
    wrong(&format!("At most {} people fit into a group.", book::MOST))
}

fn named(name: &str) -> Result<()> {
    match book::called(name).is_empty() {
        true => Err(wrong("The group needs a name.")),
        false => Ok(()),
    }
}

impl Groups {
    /// All of these can be sent to, and none is the user.
    fn reached(&self, people: &[String]) -> Result<Vec<String>> {
        let nodes = self.nodes.lock().unwrap();
        let mut all: Vec<String> = Vec::new();
        for to in people {
            let to = crate::people::way(to)?;
            if to.parse().is_ok_and(|p: PeerId| nodes.contains_key(&p)) {
                return Err(wrong("You're in it anyway."));
            }
            if !all.contains(&to) {
                all.push(to);
            }
        }
        Ok(all)
    }
}
