//! What modules do for each other and to files, and what they may do.
//! `daemon_lifecycle.rs` has how they come, go and move files.

use async_trait::async_trait;
use fileshare_core::{
    engine::{Event, NodeBuilder, NodeConfig, SendOptions, Status, TransferSummary},
    manifest::TransferId,
    transport::tcp::TcpTransport,
    Identity, PeerId,
};
use fileshare_daemon::{
    module::{Compiled, Module, Setup},
    EmbeddedDaemon,
};
use fileshare_ipc::{
    ledger::{self, Ledger},
    module::{Act, Capability, Guest, Kind, Manifest, ModuleSettings, Person, View},
    protocol::{Known, PeersUpdateParams},
    Backend, IpcError, SendParams, TransferBridge,
};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::broadcast;

#[path = "../../fileshare-module/examples/echo.rs"]
#[allow(dead_code)]
mod echo;

const PROGRAM: &[u8] = include_bytes!("modules/echo-2.wasm");

async fn daemon(home: &Path, extra: Vec<Arc<dyn Module>>) -> EmbeddedDaemon {
    std::fs::create_dir_all(home).unwrap();
    let cfg = home.join("daemon.toml");
    let offline = "[discovery]\nrendezvous = false\nlan = false\nmainline = false\nkad = false\nnostr = false\nbluetooth = false\n\n\
                   [transports]\nrelay = false\n\n[node]\ndedup = false\n";
    std::fs::write(&cfg, offline).unwrap();
    let opts = fileshare_daemon::DaemonOptions {
        config_path: cfg,
        state_dir: Some(home.join("state")),
        download_dir: Some(home.join("downloads")),
        socket: Some(home.join("s").to_str().unwrap().to_string()),
        tcp_bind: Some("127.0.0.1:0".into()),
        display_name: None,
        keychain: false,
        bundled_modules: None,
    };
    let started = fileshare_daemon::start_embedded_with(opts, extra).await;
    started.unwrap()
}

/// A package of the example module that says it's something else.
fn package(dir: &Path, id: &str, says: Value) -> PathBuf {
    let mut about = json!({
        "id": id, "type": "service", "name": id, "version": "1.0", "interface": "2.0",
    });
    let about_ = about.as_object_mut().unwrap();
    about_.extend(says.as_object().unwrap().clone());
    let gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    let about = about.to_string();
    for (name, data) in [("module.json", about.as_bytes()), ("module.wasm", PROGRAM)] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        tar.append_data(&mut h, name, data).unwrap();
    }
    let package = dir.join(format!("{id}.tar.gz"));
    std::fs::write(&package, tar.into_inner().unwrap().finish().unwrap()).unwrap();
    package
}

async fn ask(b: &dyn Backend, method: &str, params: Value) -> Result<Value, String> {
    b.call_ext(method, params).await.map_err(|e| e.to_string())
}

async fn install(b: &dyn Backend, package: &Path) -> Value {
    let offer = ask(b, "module.fetch", json!({ "from": package })).await;
    let offer = offer.unwrap();
    let yes = json!({ "token": offer["token"] });
    ask(b, "module.install", yes).await.unwrap();
    offer
}

/// Waits for the module to start.
async fn call(b: &dyn Backend, id: &str, method: &str, params: &str) -> Result<Value, String> {
    let what = json!({ "id": id, "method": method, "params": params });
    ask(b, "module.call", what).await
}

async fn listed(b: &dyn Backend, id: &str) -> Value {
    let all = ask(b, "module.list", json!({})).await.unwrap();
    let mut all = all.as_array().unwrap().iter();
    all.find(|m| m["id"] == id).cloned().unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread")]
async fn modules_come_with_those_they_need_and_work_together() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = daemon(&dir.path().join("a"), Vec::new()).await;
    let b = &*daemon.backend;
    let methods = json!({ "capabilities": ["methods"], "needs": ["internet"] });
    package(dir.path(), "shy", methods);
    let uses = |version: &str| {
        let shy = json!({ "id": "shy", "from": "someone/shy", "version": version });
        json!({ "capabilities": ["methods"], "uses": [shy, { "id": "zstd" }] })
    };
    let fetch = |package: PathBuf| ask(b, "module.fetch", json!({ "from": package }));
    let picky = fetch(package(dir.path(), "picky", uses("1.1"))).await;
    let why = picky.unwrap_err();
    assert!(why.contains("picky needs shy 1.1"), "{why}");
    let alone = package(dir.path(), "alone", json!({ "uses": [{ "id": "nobody" }] }));
    let why = fetch(alone).await.unwrap_err();
    assert!(why.contains("alone needs the module \"nobody\""), "{why}");

    // One question for both.
    let offer = install(b, &package(dir.path(), "social", uses("1.0"))).await;
    assert_eq!(
        offer["asks"],
        json!(["Use the module “shy”", "Use the module “zstd”"])
    );
    let with = offer["with"].as_array().unwrap();
    assert_eq!((with.len(), &with[0]["id"]), (1, &json!("shy")));
    assert_eq!(with[0]["asks"].as_array().unwrap().len(), 1);

    // They call each other, and talk over a stream.
    let met = call(b, "social", "meet", "shy").await.unwrap();
    assert_eq!(met, json!(["social", "HELLO"]));
    let why = call(b, "shy", "meet", "social").await.unwrap_err();
    assert!(why.contains("not for this module"), "{why}");
    let why = call(b, "social", "meet", "tcp").await.unwrap_err();
    assert!(why.contains("may not use"), "{why}");

    // One that's needed stays.
    let remove = |id: &str| ask(b, "module.remove", json!({ "id": id }));
    let why = remove("shy").await.unwrap_err();
    assert!(why.contains("social needs shy"), "{why}");
    for id in ["social", "shy"] {
        assert_eq!(remove(id).await.unwrap(), json!({ "removed": true }));
        assert_eq!(listed(b, id).await, Value::Null);
    }
    daemon.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_module_has_the_folders_programs_and_trust_the_user_gives_it() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = daemon(&dir.path().join("a"), Vec::new()).await;
    let b = &*daemon.backend;
    let (one, two) = (dir.path().join("one"), dir.path().join("two"));
    for d in [&one, &two] {
        std::fs::create_dir(d).unwrap();
        std::fs::write(d.join("file"), "x").unwrap();
    }
    let look = |at: &Path| {
        let look = json!({ "id": "helpful", "action": "look", "text": at.join("file") });
        ask(b, "module.act", look)
    };
    // Whether it runs programs, which waits for it to start.
    let runs = async || match cfg!(windows) {
        true => call(b, "helpful", "run", "whoami").await.map(drop),
        false => (call(b, "helpful", "run", "cat").await).map(|out| assert_eq!(out, "hello")),
    };
    let choose = |what: Value| {
        let mut p = json!({ "id": "helpful" });
        let p_ = p.as_object_mut().unwrap();
        p_.extend(what.as_object().unwrap().clone());
        ask(b, "module.choose", p)
    };

    let can = json!({ "capabilities": ["methods"], "needs": ["folders"] });
    install(b, &package(dir.path(), "helpful", can)).await;
    let why = runs().await.unwrap_err();
    assert!(why.contains("isn't allowed"), "{why}");
    assert!(look(&one).await.is_err());

    choose(json!({ "folders": [one] })).await.unwrap();
    runs().await.unwrap_err();
    look(&one).await.unwrap();
    assert!(look(&two).await.is_err());
    assert!(choose(json!({ "folders": [one.join("file")] }))
        .await
        .is_err());

    // One switch for everything, and back.
    choose(json!({ "trusted": true })).await.unwrap();
    runs().await.unwrap();
    look(&two).await.unwrap();
    let now = listed(b, "helpful").await;
    assert_eq!(
        (&now["trusted"], &now["folders"]),
        (&json!(true), &json!([one]))
    );
    assert_eq!(now["needs"], json!(["folders"]));
    choose(json!({ "trusted": false })).await.unwrap();
    runs().await.unwrap_err();
    assert!(look(&two).await.is_err());
    daemon.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_module_for_another_version_of_the_interface_is_shown_and_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("a");
    let new = |version: &str, interface: &str| {
        let says = json!({
            "version": version, "interface": interface, "capabilities": ["methods"],
        });
        package(dir.path(), "helpful", says)
    };
    let first = daemon(&home, Vec::new()).await;
    let b = &*first.backend;
    for (interface, why) in [("0.9", "has to be updated"), ("9.0", "newer version")] {
        let fetched = json!({ "from": new("1.0", interface) });
        let no = ask(b, "module.fetch", fetched).await.unwrap_err();
        assert!(no.contains(why), "{no}");
    }
    install(b, &new("1.0", "2.0")).await;
    let uses = json!({ "uses": [{ "id": "helpful", "version": "1.0" }] });
    install(b, &package(dir.path(), "picky", uses)).await;
    first.shutdown();
    drop(first);

    // As if FileShare was replaced by one that doesn't know that version.
    let about = home.join("state/modules/helpful.1/module.json");
    let mut odd: Value = serde_json::from_slice(&std::fs::read(&about).unwrap()).unwrap();
    odd["interface"] = json!("9.0");
    odd["type"] = json!("magic");
    odd["homepage"] = json!("https://x.example");
    std::fs::write(&about, odd.to_string()).unwrap();
    let again = daemon(&home, Vec::new()).await;
    let b = &*again.backend;
    let m = listed(b, "helpful").await;
    let problem = m["view"]["problem"].as_str().unwrap();
    assert!(problem.contains("newer version of FileShare"), "{problem}");
    assert_eq!(
        (&m["version"], &m["homepage"]),
        (&json!("1.0"), &json!("https://x.example"))
    );
    let update = json!({ "id": "helpful" });
    let why = ask(b, "module.update", update).await.unwrap_err();
    assert!(why.contains("wasn't added from the internet"), "{why}");
    install(b, &new("1.1", "2.0")).await;
    call(b, "helpful", "who", "").await.unwrap();
    let m = listed(b, "helpful").await;
    assert_eq!(m["version"], "1.1");
    assert_eq!(m["view"]["problem"], Value::Null);

    // Another first number, and what needs it can't go on.
    let offer = json!({ "from": new("2.0", "2.0") });
    let offer = ask(b, "module.fetch", offer).await.unwrap();
    let yes = json!({ "token": offer["token"] });
    let why = ask(b, "module.install", yes).await.unwrap_err();
    assert!(why.contains("picky can't use helpful 2.0"), "{why}");
    assert_eq!(listed(b, "helpful").await["version"], "1.1");
    again.shutdown();
}

const CHANGES: &str = r#"{"id": "echo", "type": "change", "name": "Echo", "version": "1.0",
    "interface": "2.0", "capabilities": ["send", "receive", "prepare", "finish", "pack", "keep", "methods"],
    "needs": ["files"]}"#;

#[tokio::test(flavor = "multi_thread")]
async fn modules_change_files_between_devices() {
    let dir = tempfile::tempdir().unwrap();
    let home = |name: &str| dir.path().join(name);
    // Added on one, compiled in on the other.
    let here = daemon(&home("here"), Vec::new()).await;
    let compiled = Compiled {
        about: CHANGES,
        main: || Box::pin(echo::echo()),
    };
    let there = daemon(&home("there"), vec![Arc::new(compiled)]).await;
    let (a, b) = (&*here.backend, &*there.backend);
    install(
        a,
        &package(dir.path(), "echo", serde_json::from_str(CHANGES).unwrap()),
    )
    .await;
    for d in [a, b] {
        call(d, "echo", "who", "").await.unwrap();
    }
    let you = b.status().await.unwrap();
    a.peers_add(you.peer_id, you.listen, None).await.unwrap();

    let files = dir.path().join("files");
    std::fs::create_dir(&files).unwrap();
    let noise: Vec<u8> = (0..600_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    std::fs::write(files.join("noise.bin"), &noise).unwrap();
    std::fs::write(files.join("hello.txt"), "hello").unwrap();

    let send = async |to: &str, what: PathBuf, modules: Option<&[&str]>| {
        let p = SendParams {
            to: to.into(),
            paths: vec![what],
            modules: modules.map(|m| m.iter().map(|m| m.to_string()).collect()),
            ..SendParams::default()
        };
        a.send_as(p).await.unwrap()
    };
    let arrived = async |modules: Option<&[&str]>| {
        let id = send(&you.peer_id.to_string(), files.clone(), modules).await;
        for _ in 0..400 {
            let t = b.transfers_get(id).await.ok();
            match t.as_ref().map(|t| &t.status) {
                Some(Status::AwaitingDecision) => b.accept(id, None, None).await.unwrap(),
                Some(Status::Completed) => break,
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let t = b.transfers_get(id).await.unwrap();
        assert_eq!(t.status, Status::Completed);
        let at = |name: &str| {
            let f = t.files.iter().find(|f| f.path.ends_with(name)).unwrap();
            f.destination.clone().unwrap()
        };
        assert_eq!(std::fs::read(at("noise.bin")).unwrap(), noise);
        // It's changed right after it arrived.
        let mut text = String::new();
        for _ in 0..100 {
            text = std::fs::read_to_string(at("hello.txt")).unwrap();
            if text.ends_with("received") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (text, b.transfers_map(id).await.unwrap())
    };

    let (text, map) = arrived(None).await;
    assert_eq!(text, "hello, sent, received");
    assert!(map.raw_bytes >= noise.len() as u64);
    // Now they have it.
    let (_, map) = arrived(None).await;
    assert_eq!((map.raw_bytes, map.dedup_bytes), (0, map.total_bytes));

    // It isn't stopped meanwhile.
    let trust = json!({ "id": "echo", "trusted": true });
    let why = ask(a, "module.choose", trust).await.unwrap_err();
    assert!(why.contains("busy with files"), "{why}");

    // Only when picked.
    let choose = json!({ "id": "echo", "always": false });
    ask(a, "module.choose", choose).await.unwrap();
    assert_eq!(arrived(None).await.0, "hello, received");
    assert_eq!(arrived(Some(&["echo"])).await.0, "hello, sent, received");

    // What another kind of module sends as well.
    for (modules, text) in [(&["echo"][..], "hello, sent"), (&[], "hello")] {
        let id = send("echo://me", files.join("hello.txt"), Some(modules)).await;
        // What it said before the answer may come after it.
        let mut t = a.transfers_get(id).await.unwrap();
        for _ in 0..100 {
            if t.status.is_final() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            t = a.transfers_get(id).await.unwrap();
        }
        assert_eq!(t.status, Status::Completed, "{t:?}");
        let got = home("here").join("downloads/hello.txt");
        assert_eq!(std::fs::read_to_string(&got).unwrap(), text);
    }

    let made = home("here").join("downloads/.fileshare-made-for-modules");
    for _ in 0..100 {
        if !made.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!made.exists());

    // FileShare's own are modules too, and are told apart.
    let zstd = listed(a, "zstd").await;
    assert_eq!(
        (&zstd["type"], &zstd["on"]),
        (&json!("change"), &json!(true))
    );
    let off = a.config_set("node.compress".into(), json!(false)).await;
    off.unwrap();
    assert_eq!(listed(a, "zstd").await["on"], json!(false));
    here.shutdown();
    there.shutdown();
}

/// A module that takes files from people, two of whom the user knows. The first
/// runs FileShare as well.
struct Friends(Arc<Ledger>, PeerId);

#[async_trait]
impl Module for Friends {
    fn about(&self) -> Manifest {
        let can = [Capability::Receive];
        Manifest::built_in("x", Kind::Transport, "X", "", &can)
    }
    async fn register(&self, setup: &mut Setup) -> fileshare_core::Result<()> {
        setup.guest(Arc::new(Self(self.0.clone(), self.1)));
        Ok(())
    }
}

#[async_trait]
impl TransferBridge for Friends {
    fn name(&self) -> &'static str {
        "X"
    }
    fn handles(&self, _: &str) -> bool {
        false
    }
    fn owns(&self, id: TransferId) -> bool {
        self.0.owns(id)
    }
    fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.subscribe()
    }
    async fn list(&self) -> Result<Vec<TransferSummary>, IpcError> {
        Ok(self.0.list())
    }
    async fn get(&self, id: TransferId) -> Result<TransferSummary, IpcError> {
        self.0.get(id)
    }
    async fn send(&self, _: String, _: Vec<PathBuf>) -> Result<TransferId, IpcError> {
        Err(IpcError::Closed)
    }
    async fn accept(&self, id: TransferId, _: Option<PathBuf>) -> Result<(), IpcError> {
        self.0.finish(id, Status::Completed);
        Ok(())
    }
    async fn reject(&self, id: TransferId) -> Result<(), IpcError> {
        self.0.cancel(id)
    }
    async fn cancel(&self, id: TransferId) -> Result<(), IpcError> {
        self.0.cancel(id)
    }
    async fn remove(&self, id: TransferId) -> Result<(), IpcError> {
        self.0.remove(id)
    }
}

#[async_trait]
impl Guest for Friends {
    fn configure(&self, _: ModuleSettings) {}
    async fn view(&self) -> View {
        let person = |(name, contact): (&str, bool)| Person {
            to: format!("x://{name}"),
            name: name.into(),
            contact,
            peers: Vec::from_iter((name == "ann").then_some(self.1)),
            ..Person::default()
        };
        View {
            people: [("ann", true), ("bob", true), ("eve", false)]
                .map(person)
                .into(),
            ..View::default()
        }
    }
    async fn act(&self, _: Act) -> Result<(), IpcError> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_a_modules_contacts_send_is_taken_without_asking() {
    let dir = tempfile::tempdir().unwrap();
    let theirs = Arc::new(Ledger::new("x://"));
    let cfg = NodeConfig::new(dir.path().join("ann"), dir.path().join("ann/got"));
    let tcp = TcpTransport {
        bind: "127.0.0.1:0".parse().unwrap(),
        port_in: None,
    };
    let node = NodeBuilder::new(Identity::generate(), cfg).transport(Arc::new(tcp));
    let node = node.start().await.unwrap();
    let friends = Friends(theirs.clone(), node.peer_id());
    let d = daemon(dir.path(), vec![Arc::new(friends)]).await;
    let b: &dyn Backend = &*d.backend;
    let mut events = b.subscribe().await.unwrap();
    // It's there once it answers.
    while listed(b, "x").await["view"]["people"][0].is_null() {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let me = b.status().await.unwrap();
    for at in me.listen {
        node.add_peer_address(me.peer_id, at);
    }
    let file = dir.path().join("hello.txt");
    std::fs::write(&file, "hello").unwrap();
    let mut asked = async |from: &str| {
        let id = if from == "ann's device" {
            let sent = node.send(me.peer_id, vec![file.clone()], SendOptions::default());
            sent.await.unwrap()
        } else {
            let files = vec![ledger::file(0, "hello.txt", 5)];
            theirs.offer(from, None, None, files).0
        };
        loop {
            let next = tokio::time::timeout(Duration::from_secs(60), events.recv());
            match next.await.expect("nothing comes").unwrap() {
                Event::OfferReceived { transfer: t } if t.id == id => return true,
                Event::TransferUpdated { transfer: t }
                    if t.id == id && t.status == Status::Completed =>
                {
                    return false
                }
                _ => {}
            }
        }
    };
    let all = ["ann/phone", "bob", "eve", "anna"];
    let accept = |way: &str, accept: bool| {
        let p = json!({ "way": way, "accept": accept });
        ask(b, "people.accept", p)
    };
    let device = "ann's device";
    for from in all.into_iter().chain([device]) {
        assert!(asked(from).await, "{from}");
    }
    accept("x://ann", true).await.unwrap();
    assert!(!asked("ann/phone").await && asked("bob").await && asked("anna").await);
    assert!(!asked(device).await);
    accept("x://bob", true).await.unwrap();
    assert!(!asked("bob").await && asked("anna").await);
    accept("x://bob", false).await.unwrap();
    assert!(!asked("ann/phone").await && asked("bob").await);

    // Who she is goes by what the module says, unless the user knows better.
    let hers = node.peer_id().to_string();
    let everyone = async || -> Vec<(Vec<String>, bool, Vec<bool>)> {
        let all = ask(b, "people.list", json!({})).await.unwrap();
        let all: Vec<Known> = serde_json::from_value(all).unwrap();
        let ways = |p: &Known| p.ways.iter().map(|w| w.to.clone()).collect();
        let sure = |p: &Known| p.ways.iter().map(|w| w.sure).collect();
        let who = |p: &Known| (ways(p), p.accepts, sure(p));
        all.iter().map(who).collect()
    };
    let is = |ways: &[&str], accepts, sure: &[bool]| {
        let ways = ways.iter().map(|w| w.to_string()).collect();
        (ways, accepts, sure.to_vec())
    };
    let bob = is(&["x://bob"], false, &[true]);
    let ann = is(&[&hers, "x://ann"], true, &[true, true]);
    assert_eq!(everyone().await, [ann, bob.clone()]);
    let join = ask(b, "people.join", json!({ "ways": ["x://ann", hers] }));
    join.await.unwrap();
    let ann = is(&["x://ann", &hers], true, &[true, true]);
    assert_eq!(everyone().await, [ann, bob.clone()]);
    assert!(!asked(device).await);

    // There's one answer for all ways to her.
    accept(&hers, false).await.unwrap();
    assert!(asked(device).await && asked("ann/phone").await);
    accept("x://ann", true).await.unwrap();
    assert!(!asked(device).await && !asked("ann/phone").await);

    // Nobody says any more that it's hers, and it was never checked.
    let split = ask(b, "people.split", json!({ "way": hers }));
    split.await.unwrap();
    let (ann, device_) = (
        is(&["x://ann"], true, &[true]),
        is(&[&hers], false, &[false]),
    );
    assert_eq!(everyone().await, [device_, ann, bob]);
    assert!(asked(device).await && !asked("ann/phone").await);
    let check = PeersUpdateParams {
        verified: Some(true),
        ..PeersUpdateParams::of(node.peer_id())
    };
    b.peers_update(check).await.unwrap();
    assert!(asked(device).await);
    accept(&hers, true).await.unwrap();
    assert!(!asked(device).await);

    // What comes from who's blocked is declined, and nobody hears of it.
    let block = |blocked: bool| {
        let p = json!({ "way": "x://bob", "blocked": blocked });
        ask(b, "people.block", p)
    };
    block(true).await.unwrap();
    assert!(!everyone().await.iter().any(|p| p.0 == ["x://bob"]));
    let is_blocked = ask(b, "people.blocked", json!({})).await.unwrap();
    assert_eq!(is_blocked, json!([{ "to": "x://bob", "name": "bob" }]));
    let files = vec![ledger::file(0, "hello.txt", 5)];
    let id = theirs.offer("bob", None, None, files).0;
    while theirs.owns(id) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let all = b.transfers_list().await.unwrap();
    assert!(!all.iter().any(|t| t.id == id));
    block(false).await.unwrap();
    assert!(asked("bob").await);
    d.shutdown();
}
