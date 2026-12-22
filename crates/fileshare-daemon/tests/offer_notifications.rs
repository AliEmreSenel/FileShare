//! Offers as desktop notifications (`notify::run`), against a stand-in
//! notification server on a private D-Bus.
#![cfg(target_os = "linux")]

use fileshare_core::{
    discovery::MemDiscovery,
    engine::{Node, NodeBuilder, NodeConfig, SendOptions},
    manifest::TransferId,
    store::Status,
    transport::MemNetwork,
    Identity,
};
use fileshare_ipc::EmbeddedBackend;
use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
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
        _hints: HashMap<String, OwnedValue>,
        _expire: i32,
    ) -> u32 {
        let mut all = self.0.lock().unwrap();
        let shown = Shown {
            title: summary,
            body,
            actions,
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
    fn get(&self, id: u32) -> Option<Shown> {
        self.0.lock().unwrap().get(id as usize - 1).cloned()
    }
}

async fn press(bus: &zbus::Connection, id: u32, key: &str) {
    bus.emit_signal(None::<()>, PATH, NAME, "ActionInvoked", &(id, key))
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
    let refused = Arc::new(AtomicBool::new(false));
    let (shut_tx, shut) = watch::channel(false);
    let running = tokio::spawn(fileshare_daemon::notify::run(
        bus.connect().await,
        Arc::new(EmbeddedBackend::new(bob.clone())),
        {
            let (enabled, refused) = (enabled.clone(), refused.clone());
            move || {
                let on = enabled.load(Ordering::Relaxed);
                refused.fetch_or(!on, Ordering::Relaxed);
                on
            }
        },
        shut,
    ));

    // An offer from before the desktop was up shows once it is.
    let first = offer().await;
    let desktop = Desktop::default();
    let server = bus.connect().await;
    server
        .object_server()
        .at(PATH, desktop.clone())
        .await
        .unwrap();
    server.request_name(NAME).await.unwrap();
    until("notification", || desktop.get(1).is_some()).await;
    let shown = desktop.get(1).unwrap();
    assert_eq!(shown.title, "Alice wants to send you files");
    assert_eq!(shown.body, "this &amp; that.txt · 5 B");
    assert_eq!(shown.actions[1], "Accept");
    assert_eq!(shown.actions[3], "Decline");

    press(&server, 1, &shown.actions[0]).await;
    until("completion", || status(&first) == Status::Completed).await;
    until("closing", || desktop.get(1).unwrap().closed).await;

    // Neither an offer that isn't shown (any more) nor another application's
    // button named like ours is answered, or complained about.
    press(&server, 1, &shown.actions[0]).await;
    let second = offer().await;
    until("notification", || desktop.get(2).is_some()).await;
    press(&server, 2, "accept").await;
    press(&server, 2, &desktop.get(2).unwrap().actions[2]).await;
    until("answer", || status(&second) != Status::AwaitingDecision).await;
    assert!(matches!(status(&second), Status::Rejected { .. }));

    enabled.store(false, Ordering::Relaxed);
    offer().await;
    until("look at the switch", || refused.load(Ordering::Relaxed)).await;
    enabled.store(true, Ordering::Relaxed);
    let fourth = offer().await;
    until("notification", || desktop.get(3).is_some()).await;
    let ours = format!("accept:{fourth}");
    assert_eq!(desktop.get(3).unwrap().actions[0], ours, "third was shown");

    // With the daemon gone nobody would answer the buttons.
    shut_tx.send(true).unwrap();
    running.await.unwrap().unwrap();
    assert!(desktop.get(3).unwrap().closed);
}
