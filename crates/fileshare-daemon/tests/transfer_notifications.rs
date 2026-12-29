//! Transfers as desktop notifications (`notify::run`), against a stand-in
//! notification server on a private D-Bus.
#![cfg(target_os = "linux")]

use fileshare_core::{
    discovery::MemDiscovery,
    engine::{Node, NodeBuilder, NodeConfig, SendOptions, Status},
    manifest::TransferId,
    store::RateLimits,
    transport::MemNetwork,
    Identity,
};
use fileshare_daemon::notify::{run, Show};
use fileshare_ipc::{Backend, EmbeddedBackend};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::watch;
use zbus::zvariant::OwnedValue;

const PATH: &str = "/org/freedesktop/Notifications";
const NAME: &str = "org.freedesktop.Notifications";

struct Bus(Child, String);

impl Bus {
    /// `None` on a machine without `dbus-daemon`.
    fn start() -> Option<Self> {
        let mut child = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address"])
            .stdout(Stdio::piped())
            .spawn()
            .ok()?;
        let mut address = String::new();
        BufReader::new(child.stdout.take()?)
            .read_line(&mut address)
            .ok()?;
        Some(Self(child, address.trim().to_string()))
    }

    async fn connect(&self) -> zbus::Connection {
        let address = self.1.as_str();
        let builder = zbus::connection::Builder::address(address).unwrap();
        builder.build().await.unwrap()
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Clone, Debug)]
struct Shown {
    title: String,
    body: String,
    actions: Vec<String>,
    percent: Option<i32>,
    expire: i32,
    closed: bool,
}

/// Notification `n` is at index `n - 1`.
#[derive(Clone, Default)]
struct Desktop(Arc<Mutex<Vec<Shown>>>);

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl Desktop {
    #[allow(clippy::too_many_arguments)]
    fn notify(
        &self,
        _app: &str,
        replaces: u32,
        _icon: &str,
        summary: String,
        body: String,
        actions: Vec<String>,
        hints: HashMap<String, OwnedValue>,
        expire: i32,
    ) -> u32 {
        let mut all = self.0.lock().unwrap();
        let shown = Shown {
            title: summary,
            body,
            actions,
            percent: hints.get("value").and_then(|v| v.downcast_ref().ok()),
            expire,
            closed: false,
        };
        if let Some(old) = all.get_mut((replaces as usize).wrapping_sub(1)) {
            *old = shown;
            return replaces;
        }
        all.push(shown);
        all.len() as u32
    }
    fn close_notification(&self, id: u32) {
        self.0.lock().unwrap()[id as usize - 1].closed = true;
    }
    fn get_capabilities(&self) -> Vec<String> {
        vec!["actions".into(), "body".into(), "body-markup".into()]
    }
}

impl Desktop {
    async fn start(&self, bus: &Bus) -> zbus::Connection {
        let address = bus.1.as_str();
        let builder = zbus::connection::Builder::address(address).unwrap();
        // All at once, or the first call may come before anyone answers.
        let builder = builder.serve_at(PATH, self.clone()).unwrap();
        builder.name(NAME).unwrap().build().await.unwrap()
    }
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    fn get(&self, id: u32) -> Option<Shown> {
        self.0.lock().unwrap().get(id as usize - 1).cloned()
    }
}

async fn press(bus: &zbus::Connection, id: u32, key: &str) {
    bus.emit_signal(None::<()>, PATH, NAME, "ActionInvoked", &(id, key))
        .await
        .unwrap();
}

/// The server's side of a notification going away.
async fn close(bus: &zbus::Connection, id: u32, why: u32) {
    bus.emit_signal(None::<()>, PATH, NAME, "NotificationClosed", &(id, why))
        .await
        .unwrap();
}

async fn until(what: &str, check: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(tokio::time::Instant::now() < deadline, "no {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn node(net: &MemNetwork, disc: &MemDiscovery, name: &str, dir: &Path) -> Node {
    let mut cfg = NodeConfig::new(dir.join("state"), dir.join("downloads"));
    cfg.display_name = Some(name.into());
    let node = NodeBuilder::new(Identity::generate(), cfg)
        .transport(Arc::new(net.transport(name)))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap();
    node.announce().await;
    node
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offers_are_answered_from_their_notifications() {
    let Some(bus) = Bus::start() else {
        eprintln!("skipped: no dbus-daemon");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let alice = node(&net, &disc, "Alice", &dir.path().join("a")).await;
    let bob = node(&net, &disc, "Bob", &dir.path().join("b")).await;
    let file = dir.path().join("this & that.txt");
    std::fs::write(&file, b"hello").unwrap();
    let offer = || async {
        let paths = vec![file.clone()];
        let sent = alice.send(bob.peer_id(), paths, SendOptions::default());
        let id = sent.await.unwrap();
        until("offer", || bob.transfer(&id).is_some()).await;
        id
    };
    let status = |id: &TransferId| bob.transfer(id).unwrap().status;

    let enabled = Arc::new(AtomicBool::new(true));
    let (shut_tx, shut) = watch::channel(false);
    let backend = Arc::new(EmbeddedBackend::new(bob.clone()));
    let offers = enabled.clone();
    let show = move || Show {
        offers: offers.load(Ordering::Relaxed),
        transfers: true,
    };
    let running = tokio::spawn(run(bus.connect().await, backend.clone(), show, shut));

    // An offer from before the desktop was up shows once it is.
    let first = offer().await;
    let desktop = Desktop::default();
    let server = desktop.start(&bus).await;
    until("notification", || desktop.get(1).is_some()).await;
    let shown = desktop.get(1).unwrap();
    assert_eq!(shown.title, "Alice, not a contact, wants to send you files");
    assert_eq!(shown.body, "this &amp; that.txt · 5 B");
    assert_eq!(shown.actions[1], "Accept");
    assert_eq!(shown.actions[3], "Decline");

    press(&server, 1, &shown.actions[0]).await;
    until("completion", || status(&first) == Status::Completed).await;
    until("closing", || desktop.get(1).unwrap().closed).await;
    until("result", || desktop.get(2).is_some()).await;
    assert_eq!(desktop.get(2).unwrap().title, "Received from Alice");

    // Neither an offer that isn't shown (any more) nor another application's
    // button named like ours is answered, or complained about.
    press(&server, 1, &shown.actions[0]).await;
    let second = offer().await;
    until("notification", || desktop.get(3).is_some()).await;
    press(&server, 3, "accept").await;
    press(&server, 3, &desktop.get(3).unwrap().actions[2]).await;
    until("answer", || status(&second) != Status::AwaitingDecision).await;
    assert!(matches!(status(&second), Status::Rejected { .. }));

    // With offers off, one accepted elsewhere only shows its result.
    enabled.store(false, Ordering::Relaxed);
    let third = offer().await;
    backend.accept(third, None, None).await.unwrap();
    until("result", || desktop.get(4).is_some()).await;
    assert_eq!(desktop.get(4).unwrap().title, "Received from Alice");
    enabled.store(true, Ordering::Relaxed);
    offer().await;
    until("notification", || desktop.get(5).is_some()).await;
    assert_eq!(desktop.get(5).unwrap().actions[1], "Accept");

    // With the daemon gone nobody would answer the buttons.
    shut_tx.send(true).unwrap();
    running.await.unwrap().unwrap();
    assert!(desktop.get(5).unwrap().closed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_transfer_shows_how_it_is_getting_on() {
    let Some(bus) = Bus::start() else {
        eprintln!("skipped: no dbus-daemon");
        return;
    };
    let desktop = Desktop::default();
    let server = desktop.start(&bus).await;
    let dir = tempfile::tempdir().unwrap();
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let alice = node(&net, &disc, "Alice", &dir.path().join("a")).await;
    let bob = node(&net, &disc, "Bob", &dir.path().join("b")).await;
    let download = |download| RateLimits {
        download,
        ..Default::default()
    };
    bob.set_rate_limits(download(Some(200_000)));
    let backend = Arc::new(EmbeddedBackend::new(bob.clone()));
    let (shut_tx, shut) = watch::channel(false);
    let show = || Show {
        offers: false,
        transfers: true,
    };
    let running = tokio::spawn(run(bus.connect().await, backend.clone(), show, shut));

    let file = dir.path().join("film.bin");
    // Incompressible, so the limit counts all of it.
    let mut noise = 1u64;
    let bytes: Vec<u8> = (0..6_000_000)
        .map(|_| {
            noise = noise.wrapping_mul(6364136223846793005).wrapping_add(1);
            (noise >> 56) as u8
        })
        .collect();
    std::fs::write(&file, bytes).unwrap();
    let sent = alice.send(bob.peer_id(), vec![file], SendOptions::default());
    let id = sent.await.unwrap();
    until("offer", || bob.transfer(&id).is_some()).await;
    backend.accept(id, None, None).await.unwrap();

    until("progress", || desktop.get(1).is_some()).await;
    let shown = desktop.get(1).unwrap();
    assert_eq!(shown.title, "Receiving from Alice");
    assert!(shown.body.contains(" of 5.72 MB"), "{shown:?}");
    assert!(shown.percent.is_some_and(|p| p < 100), "{shown:?}");
    assert_eq!((shown.expire, shown.actions[1].as_str()), (0, "Pause"));

    // Paused, it may go away by itself, and is back when it goes on.
    press(&server, 1, &shown.actions[0]).await;
    until("pause", || bob.transfer(&id).unwrap().is_paused()).await;
    until("Resume", || desktop.get(1).unwrap().actions[1] == "Resume").await;
    let shown = desktop.get(1).unwrap();
    assert_eq!(
        (shown.expire, shown.body.as_str()),
        (-1, "film.bin · paused")
    );
    close(&server, 1, 1).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(desktop.count(), 1);
    backend.resume(id).await.unwrap();
    until("progress", || desktop.get(2).is_some()).await;

    // Closed by the user, only the result is shown.
    close(&server, 2, 2).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(desktop.count(), 2, "{:?}", desktop.get(3));
    assert_eq!(bob.transfer(&id).unwrap().status, Status::Active);
    bob.set_rate_limits(download(None));
    until("result", || desktop.count() == 3).await;
    let shown = desktop.get(3).unwrap();
    assert_eq!(shown.title, "Received from Alice");
    assert_eq!(shown.body, "film.bin · 5.72 MB");
    assert_eq!(shown.actions[0], format!("open:{id}"));
    assert_eq!(shown.actions[2], format!("show:{id}"));
    assert_eq!((shown.percent, shown.expire), (None, -1));
    shut_tx.send(true).unwrap();
    running.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_that_waits_says_why() {
    let Some(bus) = Bus::start() else {
        eprintln!("skipped: no dbus-daemon");
        return;
    };
    let desktop = Desktop::default();
    let _server = desktop.start(&bus).await;
    let dir = tempfile::tempdir().unwrap();
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let alice = node(&net, &disc, "Alice", &dir.path().join("a")).await;
    let bob = node(&net, &disc, "Bob", &dir.path().join("b")).await;
    let backend = Arc::new(EmbeddedBackend::new(alice.clone()));
    let (shut_tx, shut) = watch::channel(false);
    let asked = Arc::new(AtomicUsize::new(0));
    let asks = asked.clone();
    let show = move || {
        asks.fetch_add(1, Ordering::Relaxed);
        Show {
            offers: true,
            transfers: true,
        }
    };
    let running = tokio::spawn(run(bus.connect().await, backend, show, shut));
    // What waited before it began is no news.
    until("start", || asked.load(Ordering::Relaxed) > 1).await;

    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "notes").unwrap();
    let sent = alice.send(bob.peer_id(), vec![file.clone()], SendOptions::default());
    let id = sent.await.unwrap();
    until("offer", || bob.transfer(&id).is_some()).await;
    let away = dir.path().join("away");
    std::fs::rename(&file, &away).unwrap();
    bob.accept(id, Default::default()).unwrap();
    until("reason", || desktop.get(1).is_some()).await;
    let shown = desktop.get(1).unwrap();
    assert_eq!(shown.title, "Files to Bob are waiting");
    let why = "it was moved or deleted";
    assert!(shown.body.contains(why), "{shown:?}");
    let buttons = [format!("resume:{id}"), format!("cancel:{id}")];
    assert_eq!(
        [&shown.actions[0], &shown.actions[2]],
        [&buttons[0], &buttons[1]]
    );

    std::fs::rename(&away, &file).unwrap();
    until("result", || desktop.get(1).unwrap().title == "Sent to Bob").await;
    assert_eq!(desktop.count(), 1);
    shut_tx.send(true).unwrap();
    running.await.unwrap().unwrap();
}
