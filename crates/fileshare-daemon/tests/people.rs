//! Whatever the users of several devices do about each other, in any order and
//! however often FileShare is started anew: each has the contacts its user made
//! and no others, only files its user wants are taken, and nothing comes from
//! whom they blocked.
#![cfg(feature = "rendezvous")]

use fileshare_core::{
    engine::{Event, TransferSummary},
    manifest::TransferId,
    store::{PeerEntry, Status},
    Identity, PeerId,
};
use fileshare_daemon::{start_embedded, DaemonOptions, EmbeddedDaemon};
use fileshare_ipc::{
    protocol::{PeersUpdateParams, SendParams},
    Backend,
};
use fileshare_rendezvous::server::{axum_handler, Hub, HubConfig};
use serde_json::json;
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::broadcast};

async fn a_server() -> String {
    let at = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v2/ws", at.local_addr().unwrap());
    let hub = Hub::new(Identity::generate(), HubConfig::default());
    let app = axum::Router::new().route("/v2/ws", axum_handler(hub));
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(at, app).await.unwrap() });
    url
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % sides
    }

    fn one<T>(&mut self, mut of: Vec<T>) -> Option<T> {
        let n = self.roll(of.len().max(1));
        (!of.is_empty()).then(|| of.swap_remove(n))
    }
}

/// What a user has decided about someone.
#[derive(Clone, Debug, Default, PartialEq)]
struct Says {
    /// They're a contact.
    knows: bool,
    verified: bool,
    blocked: bool,
    accepts: bool,
    asks: bool,
    calls: Option<String>,
}

impl Says {
    fn of(e: &PeerEntry) -> Self {
        Self {
            knows: e.added == Some(true),
            verified: e.verified,
            blocked: e.blocked,
            accepts: e.auto_accept,
            asks: e.asks,
            calls: e.name.clone().filter(|_| e.nickname),
        }
    }

    /// `all`: from all contacts, if nothing else was said.
    fn takes(&self, all: bool) -> bool {
        self.verified && (self.accepts || all && !self.asks)
    }
}

struct Device {
    is: Option<EmbeddedDaemon>,
    api: Arc<dyn Backend>,
    dir: PathBuf,
    /// Its identities.
    ids: Vec<(String, PeerId)>,
    says: BTreeMap<PeerId, Says>,
    takes_all: bool,
    hears: broadcast::Receiver<Event>,
    /// What an app shows, which asks again when it's told that something changed.
    shows: BTreeMap<PeerId, Says>,
}

async fn start(dir: &Path) -> EmbeddedDaemon {
    let options = DaemonOptions {
        config_path: dir.join("daemon.toml"),
        state_dir: Some(dir.join("state")),
        download_dir: Some(dir.join("got")),
        socket: Some(dir.join("socket").to_str().unwrap().into()),
        tcp_bind: None,
        display_name: None,
        keychain: false,
        bundled_modules: None,
    };
    start_embedded(options).await.unwrap()
}

async fn contacts(of: &Arc<dyn Backend>) -> BTreeMap<PeerId, Says> {
    let all = of.peers_list().await.unwrap();
    let known = all.iter().map(|e| (e.peer.unwrap(), Says::of(e)));
    known.filter(|(_, says)| says.knows).collect()
}

impl Device {
    async fn new(dir: PathBuf, server: &str, more: bool) -> Self {
        std::fs::create_dir_all(&dir).unwrap();
        let settings = format!(
            "[discovery]
            lan = false
            bluetooth = false
            rendezvous_servers = [{server:?}]
            [transports]
            webrtc = false
            tcp_bind = \"127.0.0.1:0\"
            [node]
            display_name = {:?}",
            dir.file_name().unwrap()
        );
        std::fs::write(dir.join("daemon.toml"), settings).unwrap();
        let is = start(&dir).await;
        let mut ids = vec![("default".to_string(), is.node.peer_id())];
        if more {
            let new = json!({ "label": "Work" });
            let new = is.backend.call_ext("identities.create", new).await.unwrap();
            let slug = new["slug"].as_str().unwrap().to_string();
            ids.push((slug, new["peer_id"].as_str().unwrap().parse().unwrap()));
        }
        Self {
            hears: is.backend.subscribe().await.unwrap(),
            api: is.backend.clone(),
            is: Some(is),
            dir,
            ids,
            says: BTreeMap::new(),
            takes_all: false,
            shows: BTreeMap::new(),
        }
    }

    async fn transfer(&self, id: TransferId) -> Option<TransferSummary> {
        let all = self.api.transfers_list().await.unwrap();
        all.into_iter().find(|t| t.id == id)
    }
}

struct Sent {
    id: TransferId,
    /// Who sends it: which device, and as whom.
    from: (usize, PeerId),
    to: usize,
    whom: PeerId,
    /// It may be taken without asking.
    may: bool,
    said: Option<bool>,
    /// Who sends it blocked the other one later. If its files were still being
    /// prepared, it isn't listed after a restart.
    dropped: bool,
}

struct World {
    dice: Dice,
    all: Vec<Device>,
    sent: Vec<Sent>,
    log: Vec<String>,
    dir: tempfile::TempDir,
}

const DEVICES: usize = 3;

impl World {
    async fn new(seed: u64) -> Self {
        let (dir, server) = (tempfile::tempdir().unwrap(), a_server().await);
        let mut all = Vec::new();
        for (n, name) in ["ann", "bob", "eve"].into_iter().enumerate() {
            all.push(Device::new(dir.path().join(name), &server, n == 0).await);
        }
        Self {
            dice: Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
            all,
            sent: Vec::new(),
            log: Vec::new(),
            dir,
        }
    }

    fn whose(&self, id: &PeerId) -> usize {
        let has = |d: &Device| d.ids.iter().any(|(_, its)| its == id);
        self.all.iter().position(has).unwrap()
    }

    /// What may be taken by what its user says now.
    fn may(&mut self, n: usize) {
        let d = &self.all[n];
        for s in self.sent.iter_mut().filter(|s| s.to == n) {
            let says = d.says.get(&s.from.1);
            s.may |= says.is_some_and(|s| s.takes(d.takes_all));
        }
    }

    async fn send(&mut self, n: usize, to: PeerId) {
        let by = self.dice.roll(self.all[n].ids.len());
        let (slug, me) = self.all[n].ids[by].clone();
        let file = format!("{}.txt", self.sent.len());
        let file = self.dir.path().join(file);
        std::fs::write(&file, [self.sent.len() as u8; 5000]).unwrap();
        let what = json!({ "from_identity": slug, "to": to, "paths": [file] });
        let what: SendParams = serde_json::from_value(what).unwrap();
        let id = self.all[n].api.send_as(what).await.unwrap();
        self.all[n].says.entry(to).or_default().knows = true;
        self.log.push(format!("{n} sends {id} as {slug}"));
        let (whom, to, from) = (to, self.whose(&to), (n, me));
        self.sent.push(Sent {
            id,
            from,
            to,
            whom,
            may: false,
            said: None,
            dropped: false,
        });
        self.may(to);
    }

    async fn step(&mut self) {
        let n = self.dice.roll(DEVICES);
        let others: Vec<_> = (0..DEVICES)
            .filter(|o| *o != n)
            .flat_map(|o| self.all[o].ids.iter().map(|(_, id)| *id))
            .collect();
        let who = self.dice.one(others).unwrap();
        let whose = self.whose(&who);
        let (what, on) = (self.dice.roll(12), self.dice.roll(3) > 0);
        let says = self.all[n].says.get(&who).cloned().unwrap_or_default();
        let api = self.all[n].api.clone();
        let update = PeersUpdateParams::of(who);
        self.log
            .push(format!("{n} about {whose} ({who:.6}): {what} {on}"));
        let mut now = says.clone();
        match what {
            0 | 1 if !says.blocked => {
                let link = match self.all[whose].ids[0].1 == who {
                    true => self.all[whose].api.qr_mine().await.unwrap(),
                    false => format!("fileshare://add?peer={who}"),
                };
                // A card that was scanned says for sure who it is.
                let scanned = !link.contains("add?peer=");
                match scanned {
                    true => _ = api.qr_import(link).await.unwrap(),
                    false => api.peers_add(who, Vec::new(), None).await.unwrap(),
                }
                (now.knows, now.verified) = (true, says.verified || scanned);
            }
            2 | 3 if says.knows && !says.blocked => {
                let verified = Some(on);
                let update = PeersUpdateParams { verified, ..update };
                api.peers_update(update).await.unwrap();
                now.verified = on;
                (now.accepts, now.asks) = (says.accepts && on, says.asks || !on);
            }
            4 if says.knows && !says.blocked => {
                let name = format!("Number {}", self.log.len());
                let update = PeersUpdateParams {
                    name: Some(name.clone()),
                    ..update
                };
                api.peers_update(update).await.unwrap();
                now.calls = Some(name);
            }
            5 if says.knows || says.blocked => {
                api.peers_remove(who).await.unwrap();
                now = Says::default();
            }
            6 => {
                let on = on && !says.blocked;
                api.peers_block(who, on).await.unwrap();
                now.blocked = on;
                if on {
                    (now.verified, now.accepts) = (false, false);
                    let theirs = self.sent.iter_mut().filter(|s| s.from.0 == n);
                    theirs
                        .filter(|s| s.whom == who)
                        .for_each(|s| s.dropped = true);
                }
            }
            7 if says.verified => {
                let what = json!({ "way": who, "accept": on });
                api.call_ext("people.accept", what).await.unwrap();
                (now.accepts, now.asks) = (on, !on);
            }
            8 => {
                let key = "node.accept_from_contacts".to_string();
                api.config_set(key, json!(on)).await.unwrap();
                self.all[n].takes_all = on;
            }
            9 => {
                drop(api);
                let d = &mut self.all[n];
                d.is.take().unwrap().shutdown();
                let is = start(&d.dir).await;
                (d.api, d.hears) = (is.backend.clone(), is.backend.subscribe().await.unwrap());
                (d.is, d.shows) = (Some(is), contacts(&d.api).await);
            }
            _ if !says.blocked && self.sent.len() < 12 => return self.send(n, who).await,
            _ => return,
        }
        self.all[n].says.insert(who, now);
        self.may(n);
    }

    /// Someone who's asked says yes or no.
    async fn answer(&mut self) {
        for i in 0..self.sent.len() {
            let s = &self.sent[i];
            let t = self.all[s.to].transfer(s.id).await;
            if !t.is_some_and(|t| t.status == Status::AwaitingDecision) {
                continue;
            }
            let yes = self.dice.roll(3) > 0;
            let api = &self.all[s.to].api;
            // It may be taken, or taken back, in this moment.
            let done = match yes {
                true => api.accept(s.id, None, None).await,
                false => api.reject(s.id, None).await,
            };
            self.log
                .push(format!("{} says {yes} to {}: {done:?}", s.to, s.id));
            if done.is_ok() {
                let (from, to) = (s.from.1, s.to);
                self.sent[i].said = Some(yes);
                self.all[to].says.entry(from).or_default().knows |= yes;
            }
        }
    }

    async fn check(&mut self) {
        for (n, d) in self.all.iter_mut().enumerate() {
            // Who's blocked is listed too, and gone again once they aren't.
            let says = d.says.iter().filter(|(_, s)| s.knows || s.blocked);
            let listed = |s: &Says| Says {
                knows: true,
                ..s.clone()
            };
            let says: BTreeMap<_, _> = says.map(|(p, s)| (*p, listed(s))).collect();
            let is = contacts(&d.api).await;
            assert_eq!(is, says, "{n}'s contacts, and what its user said");
            // Told within a moment.
            let since = Instant::now();
            while d.shows != is {
                let late = since.elapsed() > Duration::from_secs(5);
                assert!(!late, "{n}'s app shows {:?}, not {is:?}", d.shows);
                let told = tokio::time::timeout(Duration::from_secs(5), d.hears.recv()).await;
                if let Ok(Ok(Event::PeerUpdated { .. } | Event::Missed)) = told {
                    d.shows = contacts(&d.api).await;
                }
            }
        }
        for s in &self.sent {
            let d = &self.all[s.to];
            let Some(t) = d.transfer(s.id).await else {
                continue;
            };
            let taken = matches!(t.status, Status::Active | Status::Completed);
            assert!(!taken || s.may || s.said == Some(true), "{} is taken", s.id);
            let blocked = d.says.get(&s.from.1).is_some_and(|s| s.blocked);
            assert!(!blocked || t.status.is_terminal(), "{} is there", s.id);
        }
    }

    /// Unless one of them blocks the other, all that's sent gets there.
    async fn rests(&mut self) {
        let since = Instant::now();
        loop {
            self.answer().await;
            self.check().await;
            let mut open = Vec::new();
            for s in &self.sent {
                let blocks = |n: usize, whom: &[PeerId]| {
                    let says = &self.all[n].says;
                    whom.iter().any(|p| says.get(p).is_some_and(|s| s.blocked))
                };
                let theirs: Vec<_> = self.all[s.to].ids.iter().map(|(_, id)| *id).collect();
                let apart = blocks(s.to, &[s.from.1]) || blocks(s.from.0, &theirs);
                let t = self.all[s.from.0].transfer(s.id).await;
                assert!(t.is_some() || s.dropped, "{} is gone at its sender", s.id);
                open.extend(t.filter(|t| !apart && !t.status.is_terminal()));
            }
            if open.is_empty() {
                return;
            }
            let long = since.elapsed() > Duration::from_secs(60);
            assert!(!long, "these never get there: {open:#?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Says what happened if it went wrong.
struct Tell(u64, World);

impl Drop for Tell {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}\nFILESHARE_CHAOS_SEED={}", self.1.log.join("\n"), self.0);
        }
    }
}

/// `FILESHARE_CHAOS_SEED=n` for one of them, `FILESHARE_CHAOS_RUNS=n` for more.
#[tokio::test(flavor = "multi_thread")]
async fn whatever_people_do_about_each_other() {
    let set = |var| std::env::var(var).ok().and_then(|n| n.parse::<u64>().ok());
    let seeds = match (set("FILESHARE_CHAOS_SEED"), set("FILESHARE_CHAOS_RUNS")) {
        (Some(one), None) => one..one + 1,
        (from, runs) => from.unwrap_or(1)..from.unwrap_or(1) + runs.unwrap_or(2),
    };
    for seed in seeds {
        let mut now = Tell(seed, World::new(seed).await);
        let world = &mut now.1;
        for _ in 0..40 {
            world.step().await;
            let pause = [0, 20, 200][world.dice.roll(3)];
            tokio::time::sleep(Duration::from_millis(pause)).await;
            if world.dice.roll(3) == 0 {
                world.answer().await;
            }
            world.check().await;
        }
        world.rests().await;
    }
}
