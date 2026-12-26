//! What the user decided about people, whatever network reaches them: which of
//! the ways to reach someone lead to the same person, and which modules'
//! contacts may send without asking.
//!
//! A way is what `transfers.send` takes as `to`: a device's key, or what a
//! module calls someone (`module::Person::to`).

use crate::{config::DaemonConfig, module::BackendSlot};
use async_trait::async_trait;
use fileshare_core::{engine::Vouch, store::write_atomic, PeerId};
use fileshare_ipc::{
    codes, module::View, protocol::PeersUpdateParams, Backend, IpcError, MethodHandler, Result,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

/// Longer ones aren't anyone's.
const LONGEST: usize = 1024;

/// All ways to one person: the first is the one to use.
type Ways = Vec<String>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    /// Whom the user put together or apart. One with a single way isn't who a
    /// module says.
    people: Vec<Ways>,
    /// Modules' contacts whose files are taken without asking, or never.
    accept: BTreeMap<String, bool>,
}

/// Someone who can be sent to now.
struct Contact {
    way: String,
    /// What the user knows them as.
    name: Option<String>,
    /// The devices that are theirs too, a module says.
    devices: Vec<String>,
    /// Their files are taken without asking.
    accepts: bool,
}

pub struct People {
    at: PathBuf,
    saved: Mutex<Saved>,
    cfg: Arc<RwLock<DaemonConfig>>,
    backend: BackendSlot,
}

impl People {
    /// Those in the FileShare whose files are in `state_dir`.
    pub fn open(state_dir: &Path, cfg: Arc<RwLock<DaemonConfig>>, backend: BackendSlot) -> Self {
        let at = state_dir.join("people.json");
        let saved = match std::fs::read(&at) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                let kept = at.with_extension("json.damaged");
                tracing::warn!("who's who can't be read ({e}), see {}", kept.display());
                let _ = std::fs::copy(&at, &kept);
                Saved::default()
            }),
            Err(e) => {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!("who's who can't be read: {e}");
                }
                Saved::default()
            }
        };
        Self {
            at,
            saved: Mutex::new(saved),
            cfg,
            backend,
        }
    }

    /// Whether files of the one at a module's `address` are taken without
    /// asking, if the user decided that.
    pub fn accepts(&self, address: &str) -> Option<bool> {
        let saved = self.saved.lock().unwrap();
        let mut all = saved.accept.iter();
        all.find(|(way, _)| leads_to(way, address))
            .map(|(_, on)| *on)
    }

    fn change<T>(&self, change: impl FnOnce(&mut Saved) -> T) -> Result<T> {
        let mut saved = self.saved.lock().unwrap();
        let mut new = saved.clone();
        let done = change(&mut new);
        if new != *saved {
            write_atomic(&self.at, &serde_json::to_vec_pretty(&new)?)?;
            *saved = new;
        }
        Ok(done)
    }

    fn backend(&self) -> Result<Arc<dyn Backend>> {
        let there = self.backend.get().and_then(|b| b.upgrade());
        there.ok_or(IpcError::Closed)
    }

    async fn contacts(&self) -> Result<Vec<Contact>> {
        #[derive(Deserialize)]
        struct Listed {
            view: View,
        }
        let b = self.backend()?;
        let modules = b.call_ext("module.list", json!({}));
        let (devices, modules) = futures::join!(b.peers_list(), modules);
        let all = self.cfg.read().unwrap().node.accept_from_contacts;
        let modules: Vec<Listed> = serde_json::from_value(modules?)?;
        let people = modules.into_iter().flat_map(|m| m.view.people);
        let people = people.filter(|p| p.contact).map(|p| Contact {
            accepts: self.accepts(&p.to).unwrap_or(all),
            devices: p.peers.iter().map(PeerId::to_string).collect(),
            way: p.to,
            name: Some(p.name),
        });
        let mut contacts: Vec<_> = people.collect();
        // What someone sends from there is from them.
        let theirs = contacts.iter().filter(|c| c.accepts);
        let theirs: HashSet<_> = theirs.flat_map(|c| c.devices.clone()).collect();
        let devices = devices?.into_iter().filter(|p| !p.blocked);
        let devices = devices.filter_map(|p| {
            let way = p.peer?.to_string();
            Some(Contact {
                // Strangers call themselves what they like.
                name: p.name.clone().filter(|_| !p.is_stranger()),
                devices: Vec::new(),
                accepts: p.auto_accept || !p.asks && theirs.contains(&way),
                way,
            })
        });
        contacts.extend(devices);
        Ok(contacts)
    }
}

/// Whose device it is, modules say.
#[async_trait]
impl Vouch for People {
    async fn vouches(&self, peer: &PeerId) -> bool {
        let saved = self.saved.lock().unwrap().accept.values().any(|on| *on);
        if !saved && !self.cfg.read().unwrap().node.accept_from_contacts {
            return false;
        }
        let peer = peer.to_string();
        let contacts = self.contacts().await.unwrap_or_default();
        let theirs = |c: &Contact| c.accepts && c.devices.contains(&peer);
        contacts.iter().any(theirs)
    }
}

impl Saved {
    /// Everyone: as the user has it, and else as the modules say. A module's
    /// contacts come before devices in `contacts`.
    fn everyone(&self, contacts: &[Contact]) -> Vec<Ways> {
        let mut all = self.people.clone();
        let there: HashSet<&String> = contacts.iter().map(|c| &c.way).collect();
        let of = |all: &[Ways], way: &String| all.iter().position(|ways| ways.contains(way));
        for c in contacts {
            for device in c.devices.iter().filter(|d| there.contains(d)) {
                match (of(&all, &c.way), of(&all, device)) {
                    (Some(_), Some(_)) => {}
                    (Some(they), None) => all[they].push(device.clone()),
                    (None, Some(they)) => all[they].push(c.way.clone()),
                    (None, None) => all.push(vec![c.way.clone(), device.clone()]),
                }
            }
            if of(&all, &c.way).is_none() {
                all.push(vec![c.way.clone()]);
            }
        }
        all
    }

    /// `ways` lead to one person, and so does whatever leads to the same as any
    /// of them. The first is the one to use.
    fn join(&mut self, contacts: &[Contact], mut ways: Ways) {
        for they in self.everyone(contacts) {
            if they.iter().any(|w| ways.contains(w)) {
                ways.extend(they);
            }
        }
        let mut once = HashSet::new();
        ways.retain(|w| once.insert(w.clone()));
        self.put(vec![ways]);
    }

    /// `way` leads to someone else than what led to the same one.
    fn split(&mut self, contacts: &[Contact], way: &str) {
        let mut all = self.everyone(contacts).into_iter();
        if let Some(they) = all.find(|p| p.iter().any(|w| w == way)) {
            let apart = they.into_iter().partition(|w| w == way);
            self.put(vec![apart.0, apart.1]);
        }
    }

    fn put(&mut self, people: Vec<Ways>) {
        let new = |p: &Ways| !p.iter().any(|w| people.iter().flatten().any(|n| n == w));
        self.people.retain(new);
        self.people
            .extend(people.into_iter().filter(|p| !p.is_empty()));
    }
}

/// Whether the one a module calls `way` is at `address`: an account may have
/// several devices.
pub fn leads_to(way: &str, address: &str) -> bool {
    let rest = address.strip_prefix(way);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn way(way: &str) -> Result<String> {
    let way = way.trim();
    let known = way.parse::<PeerId>().is_ok() || way.contains("://");
    match known && way.len() <= LONGEST {
        true => Ok(way.into()),
        false => Err(IpcError::InvalidParams(format!(
            "{way:?} is neither a device nor anyone a module reaches"
        ))),
    }
}

#[derive(Deserialize)]
struct Join {
    ways: Ways,
}

#[derive(Deserialize)]
struct Split {
    way: String,
}

#[derive(Deserialize)]
struct Accept {
    way: String,
    accept: bool,
}

fn params<T: DeserializeOwned>(params: Value) -> Result<T> {
    serde_json::from_value(params).map_err(|e| IpcError::InvalidParams(e.to_string()))
}

#[async_trait]
impl MethodHandler for People {
    async fn call(&self, method: &str, p: Value) -> Result<Value> {
        match method {
            "people.list" => {
                let contacts = self.contacts().await?;
                let mut people = self.saved.lock().unwrap().everyone(&contacts);
                let there: HashSet<&String> = contacts.iter().map(|c| &c.way).collect();
                people
                    .iter_mut()
                    .for_each(|p| p.retain(|w| there.contains(w)));
                people.retain(|p| !p.is_empty());
                let accept = contacts.iter().filter(|c| c.accepts).map(|c| &c.way);
                let names = contacts
                    .iter()
                    .flat_map(|c| Some((&c.way, c.name.as_ref()?)));
                return Ok(json!({
                    "people": people,
                    "names": names.collect::<BTreeMap<_, _>>(),
                    "accept": accept.collect::<Vec<_>>(),
                }));
            }
            "people.join" => {
                let ways = params::<Join>(p)?.ways;
                let ways: Ways = ways.iter().map(|w| way(w)).collect::<Result<_>>()?;
                let contacts = self.contacts().await?;
                self.change(|all| all.join(&contacts, ways))?;
            }
            "people.split" => {
                let way = way(&params::<Split>(p)?.way)?;
                let contacts = self.contacts().await?;
                self.change(|all| all.split(&contacts, &way))?;
            }
            "people.accept" => {
                let Accept { way: of, accept } = params(p)?;
                let of = way(&of)?;
                if let Ok(peer) = of.parse() {
                    let p = PeersUpdateParams {
                        peer,
                        auto_accept: Some(accept),
                        name: None,
                        verified: None,
                        dest_dir: None,
                        preferred_identity: None,
                        limits: None,
                    };
                    self.backend()?.peers_update(p).await?;
                } else {
                    self.change(|all| all.accept.insert(of, accept))?;
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn at(dir: &Path) -> People {
        People::open(dir, Arc::default(), Arc::default())
    }

    /// Ideally everyone is one person, whatever the user puts together or apart
    /// and in whatever order, and whichever modules are there meanwhile: all
    /// that's told to be the same is, all that's told not to be isn't, nothing
    /// else changes, and what's gone for a while is back where it was.
    #[test]
    fn everyone_is_who_the_user_says_and_else_who_the_modules_say() {
        let ways = ["x://ann", "y://ann", "phone", "laptop"].map(String::from);
        let links: [[&[usize]; 2]; 5] = [
            [&[], &[]],
            [&[2], &[]],
            [&[2, 3], &[]],
            [&[2], &[3]],
            [&[2], &[2, 3]],
        ];
        // Each: how the contacts are, with some of them away.
        let worlds: Vec<Vec<Contact>> = (links.iter())
            .flat_map(|l| (0..1 << ways.len()).map(move |away: usize| (l, away)))
            .map(|(l, away)| {
                let there = (0..ways.len()).filter(|i| away >> i & 1 == 0);
                let contact = |i: usize| Contact {
                    way: ways[i].clone(),
                    name: None,
                    devices: (l.get(i).into_iter().copied().flatten())
                        .map(|d| ways[*d].clone())
                        .collect(),
                    accepts: false,
                };
                there.map(contact).collect()
            })
            .collect();
        let whose = |all: &[Ways], way: &String| {
            let mut they = all.iter().filter(|p| p.contains(way));
            let one = they.next().cloned();
            assert!(they.next().is_none(), "{way} is two people: {all:?}");
            one
        };
        let set = |p: &Ways| p.iter().cloned().collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        let mut next = vec![Vec::<Ways>::new()];
        while let Some(people) = next.pop() {
            if !seen.insert(people.clone()) {
                continue;
            }
            let saved = Saved {
                people,
                ..Saved::default()
            };
            for contacts in &worlds {
                let before = saved.everyone(contacts);
                for c in contacts {
                    assert!(whose(&before, &c.way).is_some());
                }
                // What the user said stays, whatever modules say.
                for p in &saved.people {
                    assert!(before.iter().any(|now| now.starts_with(p)));
                }
                for (a, b) in ways.iter().flat_map(|a| ways.iter().map(move |b| (a, b))) {
                    let mut new = saved.clone();
                    new.join(contacts, vec![a.clone(), b.clone()]);
                    let after = new.everyone(contacts);
                    let they = whose(&after, a).unwrap();
                    assert_eq!(they[0], *a);
                    let mut all = BTreeSet::from([a.clone(), b.clone()]);
                    for was in [a, b].into_iter().flat_map(|w| whose(&before, w)) {
                        all.extend(was);
                    }
                    assert_eq!(set(&they), all);
                    for p in before.iter().filter(|p| set(p).is_disjoint(&all)) {
                        assert!(after.contains(p), "{p:?} isn't any more");
                    }
                    next.push(new.people);
                }
                for way in contacts.iter().map(|c| &c.way) {
                    let mut new = saved.clone();
                    new.split(contacts, way);
                    let after = new.everyone(contacts);
                    assert_eq!(whose(&after, way).unwrap(), std::slice::from_ref(way));
                    let mut was = whose(&before, way).unwrap();
                    was.retain(|w| w != way);
                    for p in before.iter().filter(|p| !p.contains(way)).chain([&was]) {
                        assert!(p.is_empty() || after.contains(p), "{p:?} isn't any more");
                    }
                    next.push(new.people);
                }
            }
        }
        assert!(seen.len() > 100, "{}", seen.len());
    }

    #[test]
    fn what_was_said_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let all = at(dir.path());
        assert_eq!(all.accepts("x://ann/phone"), None);
        for on in [true, false] {
            let ways = ["x://ann", "x://bob"].map(String::from);
            let say = |all: &mut Saved| {
                all.accept.insert(ways[0].clone(), on);
                all.join(&[], ways[usize::from(on)..].to_vec());
            };
            all.change(say).unwrap();
            let all = at(dir.path());
            assert_eq!(all.accepts("x://ann/phone"), Some(on));
            assert_eq!(all.accepts("x://ann"), Some(on));
            assert_eq!(all.accepts("x://anna"), None);
            let people = all.saved.lock().unwrap().people.clone();
            assert_eq!(people, [ways[usize::from(on)..].to_vec()]);
        }

        // Nor is what can't be read written over.
        let there = dir.path().join("people.json");
        std::fs::write(&there, "{").unwrap();
        let all = at(dir.path());
        all.change(|all| all.accept.insert("x://ann".into(), true))
            .unwrap();
        let kept = std::fs::read(there.with_extension("json.damaged")).unwrap();
        assert_eq!(kept, b"{");
        assert_eq!(at(dir.path()).accepts("x://ann"), Some(true));
    }

    #[test]
    fn a_way_is_a_device_or_someone_a_module_reaches() {
        let device = fileshare_core::Identity::generate().peer_id();
        assert_eq!(way(" x://ann ").unwrap(), "x://ann");
        assert!(way(&device.to_string()).is_ok());
        for no in ["", "ann", &format!("x://{}", "a".repeat(2000))] {
            assert!(matches!(way(no), Err(IpcError::InvalidParams(_))));
        }
    }
}
