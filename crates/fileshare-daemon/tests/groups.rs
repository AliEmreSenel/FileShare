//! Groups between whole services that have nothing but a server to find each
//! other: who's asked, who agrees, and what's sent to all of them at once.
#![cfg(feature = "rendezvous")]

use fileshare_core::{engine::Status, Identity, PeerId};
use fileshare_daemon::{start_embedded, DaemonOptions, EmbeddedDaemon};
use fileshare_ipc::{
    protocol::{Group, SendParams, Servers},
    Backend,
};
use fileshare_rendezvous::server::{axum_handler, Hub, HubConfig};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::net::TcpListener;

async fn a_server() -> String {
    let at = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/v2/ws", at.local_addr().unwrap());
    let hub = Hub::new(Identity::generate(), HubConfig::default());
    let app = axum::Router::new().route("/v2/ws", axum_handler(hub));
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(at, app).await.unwrap() });
    url
}

struct Device {
    is: EmbeddedDaemon,
    dir: PathBuf,
    id: PeerId,
}

impl Device {
    async fn start(dir: &Path, name: &str, server: &str) -> Self {
        let dir = dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("daemon.toml");
        let settings = format!(
            "[discovery]
            lan = false
            mainline = false
            kad = false
            nostr = false
            bluetooth = false
            rendezvous_servers = [{server:?}]
            [transports]
            webrtc = false
            quic = false
            ice = false
            tcp_bind = \"127.0.0.1:0\"
            [node]
            display_name = {name:?}"
        );
        std::fs::write(&config, settings).unwrap();
        let options = DaemonOptions {
            config_path: config,
            state_dir: Some(dir.join("state")),
            download_dir: Some(dir.join("got")),
            socket: Some(dir.join("socket").to_str().unwrap().into()),
            tcp_bind: None,
            display_name: None,
            keychain: false,
            bundled_modules: None,
        };
        let is = start_embedded(options).await.unwrap();
        let id = is.node.peer_id();
        Self { is, dir, id }
    }

    async fn call(&self, what: &str, with: Value) -> Value {
        let method = format!("groups.{what}");
        self.is.backend.call_ext(&method, with).await.unwrap()
    }

    async fn groups(&self) -> Vec<Group> {
        Group::all(&*self.is.backend).await.unwrap()
    }

    async fn only_group(&self) -> Option<Group> {
        let mut all = self.groups().await;
        assert!(all.len() <= 1, "{all:#?}");
        all.pop()
    }

    async fn until(&self, what: &str, is: impl Fn(Option<&Group>) -> bool) -> Option<Group> {
        for _ in 0..600 {
            let now = self.only_group().await;
            if is(now.as_ref()) {
                return now;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("never {what}: {:#?}", self.only_group().await);
    }

    async fn is_asked(&self) -> Group {
        let asked = |g: Option<&Group>| g.is_some_and(|g| g.asks);
        self.until("asked", asked).await.unwrap()
    }

    async fn answers(&self, g: &Group, yes: bool) {
        self.call("answer", json!({ "group": g.to, "yes": yes }))
            .await;
    }
}

fn who(g: &Group) -> Vec<(&str, Option<bool>)> {
    let name = |p: &fileshare_ipc::protocol::GroupPerson| p.to.clone();
    let mut all: Vec<_> = g.people.iter().collect();
    all.sort_by_key(|p| p.name.clone().unwrap_or_else(|| name(p)));
    let all = all.into_iter();
    all.map(|p| (p.name.as_deref().unwrap_or("?"), p.shares))
        .collect()
}

/// What a user makes, others are asked about, and answer; then all of them get
/// what one of them sends, some of it from each other. Nobody but who made it
/// has the others as contacts.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_is_asked_agrees_and_shares() {
    let tmp = tempfile::tempdir().unwrap();
    let server = a_server().await;
    let start = |name| Device::start(tmp.path(), name, &server);
    let (ann, bob, eve, zoe) = tokio::join!(start("ann"), start("bob"), start("eve"), start("zoe"));
    let all = [&bob, &eve, &zoe];
    let people: Vec<_> = all.iter().map(|d| d.id.to_string()).collect();
    let made = ann.call("create", json!({ "name": "Trip", "people": people }));
    let made = made.await["to"].as_str().unwrap().to_string();

    for d in all {
        let g = d.is_asked().await;
        assert_eq!((g.name.as_str(), &g.to), ("Trip", &made));
        assert_eq!(g.owner.as_ref().unwrap().to, ann.id.to_string());
        d.answers(&g, d.id != zoe.id).await;
    }
    let agreed = [
        ("bob", Some(true)),
        ("eve", Some(true)),
        ("zoe", Some(false)),
    ];
    let g = ann
        .until("all answered", |g| who(g.unwrap()) == agreed)
        .await;
    assert!(g.unwrap().people.iter().all(|p| !p.unheard));
    // Those who are in it know each other, and nobody else.
    bob.until("told", |g| who(g.unwrap()) == [("eve", Some(true))])
        .await;
    eve.until("told", |g| who(g.unwrap()) == [("bob", Some(true))])
        .await;
    assert_eq!(zoe.only_group().await, None);

    // One of them sends something. It comes from everywhere.
    let number = |n: u32| n.wrapping_mul(0x9e37_79b9).to_le_bytes();
    let data: Vec<u8> = (0..3 << 19).flat_map(number).collect();
    let slowly = fileshare_core::store::RateLimits {
        upload: Some(2 << 20),
        download: None,
    };
    ann.is.node.set_rate_limits(slowly);
    let file = tmp.path().join("film");
    std::fs::write(&file, &data).unwrap();
    let what = SendParams {
        to: made.clone(),
        paths: vec![file],
        ..Default::default()
    };
    let sent = Group::send(&*ann.is.backend, what).await.unwrap();
    assert_eq!(sent.len(), 3);
    let id = |d: &Device| {
        let mut sent = sent.iter();
        sent.find(|s| s.to == d.id.to_string()).unwrap().id.unwrap()
    };
    let minute = Duration::from_secs(60);
    let there = async {
        for d in all {
            while d.is.node.transfer(&id(d)).is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            d.is.backend.accept(id(d), None, None).await.unwrap();
        }
    };
    tokio::time::timeout(minute, there).await.unwrap();
    let mut together = Vec::new();
    for d in all {
        let done = async {
            loop {
                let t = d.is.node.transfer(&id(d)).unwrap();
                if t.status == Status::Completed {
                    return t;
                }
                assert!(!t.status.is_final(), "{:?}", t.status);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let t = tokio::time::timeout(minute, done).await.unwrap();
        assert!(std::fs::read(d.dir.join("got/film")).unwrap() == data);
        match d.id == zoe.id {
            true => assert_eq!(t.shared, None),
            false => {
                let from_others = d.is.node.transfer_map(&t.id).unwrap().from_others;
                assert!(t.shared.is_some() && from_others > 1 << 20, "{from_others}");
            }
        }
        let shown = ann.is.node.transfer(&id(d)).unwrap();
        together.push(shown.shared.unwrap().id);
    }
    together.dedup();
    assert_eq!(together.len(), 1);

    // Who leaves is gone for all, and what's gone for all is gone.
    bob.call("leave", json!({ "group": made })).await;
    eve.until("told that bob left", |g| who(g.unwrap()).is_empty())
        .await;
    // Who made it can tell them from someone who never joined.
    let left = |g: Option<&Group>| {
        let mut left: Vec<_> = g.unwrap().people.iter().filter(|p| p.left).collect();
        left.pop().is_some_and(|p| p.to == bob.id.to_string()) && left.is_empty()
    };
    ann.until("told that bob left", left).await;
    assert_eq!(bob.only_group().await, None);
    let wrong = json!({ "group": made, "add": [bob.id.to_string()] });
    let wrong = eve.is.backend.call_ext("groups.change", wrong).await;
    assert!(wrong.is_err());
    ann.call("leave", json!({ "group": made })).await;
    eve.until("told that there's no group", |g| g.is_none())
        .await;
}

/// It says whether it's connected to its servers.
#[tokio::test(flavor = "multi_thread")]
async fn whether_a_server_is_there() {
    let tmp = tempfile::tempdir().unwrap();
    let server = a_server().await;
    let nothing = "ws://127.0.0.1:1/v2/ws".to_string();
    for (name, server, there) in [("ann", server, 1), ("bob", nothing, 0)] {
        let device = Device::start(tmp.path(), name, &server).await;
        let is = Servers {
            set: 1,
            connected: there,
        };
        let said = async || device.is.backend.status().await.unwrap().servers;
        for _ in 0..100 {
            if said().await == Some(is) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(said().await, Some(is));
    }
}

/// Someone in a group is told who was let in after them, before anything goes
/// to them.
#[tokio::test(flavor = "multi_thread")]
async fn who_was_let_in_later_gets_nothing_unnoticed() {
    let tmp = tempfile::tempdir().unwrap();
    let server = a_server().await;
    let start = |name| Device::start(tmp.path(), name, &server);
    let (ann, bob, eve) = tokio::join!(start("ann"), start("bob"), start("eve"));
    let with = json!({ "name": "Trip", "people": [bob.id.to_string()] });
    let made = ann.call("create", with).await["to"].clone();
    bob.answers(&bob.is_asked().await, true).await;
    let agreed = [("bob", Some(true))];
    ann.until("answered", |g| who(g.unwrap()) == agreed).await;

    let with = json!({ "group": made, "add": [eve.id.to_string()] });
    ann.call("change", with).await;
    eve.answers(&eve.is_asked().await, true).await;
    let there = |g: Option<&Group>| who(g.unwrap()) == [("eve", Some(true))];
    let g = bob.until("told", there).await.unwrap();
    assert!(g.people[0].new);
    let of_eve = |g: Option<&Group>| who(g.unwrap()) == [("bob", Some(true))];
    let g = eve.until("told", of_eve).await.unwrap();
    assert!(!g.people[0].new, "bob was there before eve");

    let file = tmp.path().join("film");
    std::fs::write(&file, "film").unwrap();
    let send = || SendParams {
        to: made.as_str().unwrap().into(),
        paths: vec![file.clone()],
        ..Default::default()
    };
    let no = Group::send(&*bob.is.backend, send()).await.unwrap_err();
    let no = no.to_string();
    assert!(no.contains("Nothing was sent yet"), "{no}");
    assert!(no.contains("ann") && no.contains("eve"), "{no}");
    assert!(bob.is.node.transfers().is_empty());
    let sent = Group::send(&*bob.is.backend, send()).await.unwrap();
    assert_eq!(sent.len(), 2, "eve and ann");
    assert!(!bob.only_group().await.unwrap().people[0].new);
}

/// Who's blocked is left out: by who sends, and by those who'd pass things on.
#[tokio::test(flavor = "multi_thread")]
async fn who_is_blocked_is_left_out() {
    let tmp = tempfile::tempdir().unwrap();
    let server = a_server().await;
    let start = |name| Device::start(tmp.path(), name, &server);
    let (ann, bob, eve, zoe) = tokio::join!(start("ann"), start("bob"), start("eve"), start("zoe"));
    let all = [&bob, &eve, &zoe];
    let people: Vec<_> = all.iter().map(|d| d.id.to_string()).collect();
    let made = ann.call("create", json!({ "name": "Trip", "people": people }));
    let made = made.await["to"].as_str().unwrap().to_string();
    for d in all {
        let g = d.is_asked().await;
        d.answers(&g, true).await;
    }
    for d in all {
        let both = |g: Option<&Group>| g.unwrap().people.len() == 2;
        d.until("told of all", both).await;
    }
    ann.is.node.block_peer(zoe.id, true).unwrap();
    bob.is.node.block_peer(eve.id, true).unwrap();

    let file = tmp.path().join("note");
    std::fs::write(&file, vec![7; 300_000]).unwrap();
    let what = SendParams {
        to: made,
        paths: vec![file],
        ..Default::default()
    };
    let sent = Group::send(&*ann.is.backend, what).await.unwrap();
    let to: Vec<_> = sent.iter().map(|s| s.to.as_str()).collect();
    assert_eq!(to.len(), 2, "{to:?}");
    for d in [&bob, &eve] {
        let sent = sent.iter().find(|s| s.to == d.id.to_string());
        let id = sent.unwrap().id.unwrap();
        let done = async {
            while d.is.node.transfer(&id).is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            d.is.backend.accept(id, None, None).await.unwrap();
            loop {
                let t = d.is.node.transfer(&id).unwrap();
                if t.status == Status::Completed {
                    let map = d.is.node.transfer_map(&id).unwrap();
                    return (t.shared.unwrap().here, map.from_others, map.to_others);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let others = tokio::time::timeout(Duration::from_secs(60), done).await;
        assert_eq!(others.unwrap(), (0, 0, 0));
    }
}

/// Whoever isn't there hears of it later, also after a restart in between.
#[tokio::test(flavor = "multi_thread")]
async fn who_was_away_is_told_later() {
    let tmp = tempfile::tempdir().unwrap();
    let server = a_server().await;
    let start = |name| Device::start(tmp.path(), name, &server);
    let (ann, bob) = tokio::join!(start("ann"), start("bob"));
    let id = bob.id.to_string();
    let stop = |d: Device| async move {
        let state = d.dir.join("state");
        d.is.shutdown();
        drop(d);
        // The next one can start.
        while fileshare_ipc::lock::InstanceLock::acquire(&state).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    stop(bob).await;
    let made = ann
        .call("create", json!({ "name": "Trip", "people": [id] }))
        .await;
    let g = ann.only_group().await.unwrap();
    assert!(g.people[0].unheard);
    stop(ann).await;
    let (ann, bob) = tokio::join!(start("ann"), start("bob"));
    let g = bob.is_asked().await;
    assert_eq!(json!({ "to": g.to }), made);
    stop(ann).await;
    // What's answered while nobody's there isn't lost either.
    bob.answers(&g, true).await;
    stop(bob).await;
    let (ann, bob) = tokio::join!(start("ann"), start("bob"));
    let agreed = [("bob", Some(true))];
    ann.until("told", |g| who(g.unwrap()) == agreed).await;
    ann.call("change", json!({ "group": g.to, "name": "Holiday" }))
        .await;
    bob.until("told", |g| g.unwrap().name == "Holiday").await;
    ann.call("change", json!({ "group": g.to, "remove": [id] }))
        .await;
    bob.until("told", |g| g.is_none()).await;
}
