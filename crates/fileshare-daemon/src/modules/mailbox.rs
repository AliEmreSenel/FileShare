//! Offline delivery of tiny transfers through rendezvous-server mailboxes.
//!
//! Outgoing: an offer whose peer has been unreachable for a while, and that
//! fits the configured size, is sealed to the peer's device key
//! ([`Node::seal_outgoing`]) and deposited on every server: which of them the
//! peer looks at isn't known. The offer stays live, so a later direct
//! connection still completes it.
//!
//! Incoming: our mailbox is polled; each box is imported as a normal offer
//! ([`Node::import_sealed`]) that needs the user's consent (or a trusted
//! contact's auto-accept) like any other.

use super::rendezvous::Servers;
use crate::{
    config::{DaemonConfig, MailboxSection},
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_core::{
    engine::Node,
    manifest::TransferId,
    store::{now_secs, write_atomic, PeerEntry, Status, ENDED_FOR},
    wire::Role,
    Error, PeerId, Result,
};
use fileshare_ipc::module::{Capability, Kind, Manifest};
use fileshare_rendezvous::client::RendezvousClient;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tokio::sync::watch;

pub struct Mailbox;

#[async_trait]
impl Module for Mailbox {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "mailbox",
            Kind::Service,
            "Mailbox",
            "Leaves small files, encrypted, on the rendezvous servers for devices that are offline.",
            &[Capability::Send, Capability::Receive],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.mailbox.enabled
    }
    fn follows(&self) -> bool {
        true
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let Servers(clients) = setup.shared().unwrap_or_default();
        let cfg = setup.config.clone();
        setup.run(move |node, shut| run(node, clients, cfg, shut));
        Ok(())
    }
}

/// Run the mailbox while `mailbox.enabled` is on. The setting is read on
/// every round, so turning it on or off (e.g. from the app's settings)
/// takes effect without a restart.
async fn run(
    node: Node,
    clients: Vec<(String, RendezvousClient)>,
    cfg: Arc<RwLock<DaemonConfig>>,
    mut shutdown: watch::Receiver<bool>,
) {
    // Next to its transfers: another identity can be the default one by now.
    let sent_path = node.state_dir().join("mailbox-sent.json");
    let mut sent = std::fs::read(&sent_path)
        .map(|b| read_sent(&b, &clients))
        .unwrap_or_default();
    let (mut held, mut later) = (Held::default(), Later::default());
    let mut warned = false;
    loop {
        let mb: MailboxSection = cfg.read().unwrap().mailbox.clone();
        if mb.enabled && clients.is_empty() && !warned {
            tracing::warn!("mailbox.enabled=true but no rendezvous servers are configured");
            warned = true;
        }
        if mb.enabled && !clients.is_empty() {
            for (_, c) in &clients {
                fetch(&node, c, &mb, &mut held).await;
            }
            if deposit(&node, &clients, &mb, &mut sent, &mut later).await {
                if let Ok(b) = serde_json::to_vec(&sent) {
                    let _ = write_atomic(&sent_path, &b);
                }
            }
        }
        // Off: look again soon, so switching it on is felt quickly.
        let wait = if mb.enabled {
            mb.poll_secs.clamp(5, 3600)
        } else {
            5
        };
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
        }
    }
}

/// What stays where it is.
#[derive(Default)]
struct Held {
    /// It can't be taken yet, and since when.
    later: HashMap<String, Instant>,
    /// It's too large for the user's settings, and they were told.
    large: HashSet<String>,
}

async fn fetch(node: &Node, c: &RendezvousClient, cfg: &MailboxSection, held: &mut Held) {
    let Held { later, large } = held;
    later.retain(|_, since| since.elapsed() < Duration::from_secs(600));
    let items = match c.mailbox_list().await {
        Ok(items) => items,
        Err(e) => {
            tracing::debug!("mailbox list failed: {e}");
            return;
        }
    };
    for item in items {
        let they = |p: &PeerEntry| p.peer == Some(item.from);
        let they = node.peers().into_iter().find(they);
        let known = they.is_some_and(|p| !p.blocked && !p.is_stranger());
        if later.contains_key(&item.mid) {
            continue;
        }
        if item.size > cfg.max_bytes && known {
            // It stays there: they'll send it when both are online, or the user
            // takes larger ones.
            if large.insert(item.mid) {
                let mb = |bytes: usize| format!("{:.1} MB", bytes as f64 / 1e6);
                let message = format!(
                    "Something waits for you on the server that's larger ({}) than what this \
                     device takes from there ({}). It comes once both devices are online.",
                    mb(item.size),
                    mb(cfg.max_bytes)
                );
                node.warn(item.from, message);
            }
            continue;
        }
        if item.size > cfg.max_bytes {
            let _ = c.mailbox_delete(&item.mid).await;
            continue;
        }
        let data = match c.mailbox_get(&item).await {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(mid = %item.mid, "mailbox get failed: {e}");
                continue;
            }
        };
        match node.import_sealed(&data.blob) {
            Ok(Some(id)) => {
                tracing::info!(%id, from = %data.from, "imported sealed transfer from mailbox")
            }
            Ok(None) => {}
            Err(e @ (Error::Io(_) | Error::Closed | Error::Refused(_))) => {
                tracing::warn!(mid = %item.mid, "cannot take mailbox item yet: {e}");
                later.insert(item.mid, Instant::now());
                continue;
            }
            Err(e) => {
                tracing::warn!(mid = %item.mid, from = %data.from, "rejected mailbox item: {e}")
            }
        }
        let _ = c.mailbox_delete(&item.mid).await;
    }
}

/// Which servers have each transfer, by their addresses, and until when.
type Sent = HashMap<TransferId, BTreeMap<String, u64>>;

/// Older versions took one server's word for all, and for good.
fn read_sent(file: &[u8], clients: &[(String, RendezvousClient)]) -> Sent {
    let all = || clients.iter().map(|(url, _)| (url.clone(), 0)).collect();
    let old = |ids: HashSet<TransferId>| ids.into_iter().map(|id| (id, all())).collect();
    serde_json::from_slice(file)
        .or_else(|_| serde_json::from_slice(file).map(old))
        .unwrap_or_default()
}

/// What a server doesn't take now: something for someone, or this one thing.
#[derive(PartialEq, Eq, Hash)]
enum Not {
    For(String, PeerId),
    This(String, TransferId),
}

/// When to try again, and how long that was after the last time. It's longer
/// each time: who's away may be so for weeks, and so may the server be full.
#[derive(Default)]
struct Later(HashMap<Not, (Instant, Duration)>);

impl Later {
    fn waits(&self, what: Not) -> bool {
        self.0
            .get(&what)
            .is_some_and(|(at, _)| Instant::now() < *at)
    }

    /// Whether it's the first time.
    fn refused(&mut self, what: Not) -> bool {
        let before = self.0.get(&what).map(|(_, wait)| *wait);
        let wait = before.map_or(Duration::from_secs(60), |w| w * 2);
        let wait = wait.min(Duration::from_secs(6 * 3600));
        self.0.insert(what, (Instant::now() + wait, wait));
        before.is_none()
    }
}

/// The same each time for the same thing, so a server has it once, however
/// often it's left there. It says nothing about it.
fn number(id: TransferId, to: &PeerId) -> u64 {
    let hash = blake3::hash(&[&id.0[..], &to.0].concat());
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().expect("8 bytes"))
}

/// Seal and deposit stale offers to unreachable peers. Returns whether
/// `sent` changed.
async fn deposit(
    node: &Node,
    clients: &[(String, RendezvousClient)],
    cfg: &MailboxSection,
    sent: &mut Sent,
    later: &mut Later,
) -> bool {
    let now = now_secs();
    let mut changed = false;
    let live: HashSet<TransferId> = node.transfers().iter().map(|t| t.id).collect();
    let before = sent.len();
    sent.retain(|id, _| live.contains(id));
    later.0.retain(|what, _| match what {
        Not::This(_, id) => live.contains(id),
        Not::For(..) => true,
    });
    changed |= sent.len() != before;
    for t in node.transfers() {
        if t.role != Role::Sender
            || t.status != Status::Offered
            || t.preparing.is_some()
            || t.bytes_total as usize > cfg.max_bytes
            || now.saturating_sub(t.created_at) < cfg.offline_after_secs
            || node.is_connected(&t.peer)
        {
            continue;
        }
        // Version 0.2 forgets what it already had from there once that's off its
        // user's list.
        let forgets = !node
            .peers()
            .iter()
            .any(|p| p.peer == Some(t.peer) && p.cuts);
        // Later it isn't taken any more.
        let lasts = (t.created_at + ENDED_FOR).saturating_sub(now);
        let lasts = lasts.min(cfg.ttl_secs);
        let there = sent.get(&t.id);
        let has = |url: &String| {
            let until = there.and_then(|all| all.get(url));
            until.is_some_and(|at| forgets || *at > now)
        };
        let waits = |url: &String| {
            later.waits(Not::For(url.clone(), t.peer)) || later.waits(Not::This(url.clone(), t.id))
        };
        let lacks = |url: &String| lasts > 0 && !has(url) && !waits(url);
        let left = clients
            .iter()
            .filter(|(url, c)| c.is_connected() && lacks(url));
        let left: Vec<_> = left.collect();
        if left.is_empty() {
            continue;
        }
        let boxed = match node.seal_outgoing(t.id, cfg.max_bytes).await {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!(id = %t.id, "not sealing for mailbox: {e}");
                continue;
            }
        };
        for (url, c) in left {
            match c
                .mailbox_put(t.peer, number(t.id, &t.peer), &boxed, lasts)
                .await
            {
                Ok(()) => {
                    later.0.remove(&Not::For(url.clone(), t.peer));
                    tracing::info!(id = %t.id, peer = %t.peer, %url, bytes = boxed.len(), "deposited sealed transfer in mailbox");
                    sent.entry(t.id)
                        .or_default()
                        .insert(url.clone(), now + lasts);
                    changed = true;
                }
                Err(e) => {
                    let what = match e {
                        // A smaller one may still fit.
                        Error::Malformed(_) => Not::This(url.clone(), t.id),
                        _ => Not::For(url.clone(), t.peer),
                    };
                    if later.refused(what) {
                        tracing::info!(id = %t.id, %url, "can't leave it in the mailbox yet: {e}");
                    }
                }
            }
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::testing::hub;
    use fileshare_core::{
        engine::{NodeBuilder, NodeConfig, SendOptions},
        transport::MemNetwork,
        Identity,
    };
    use fileshare_rendezvous::{client::ClientConfig, server::HubConfig};
    use tokio::net::TcpListener;

    /// A server without room for more isn't sent the same things again and again,
    /// and once it has room it gets them all.
    #[tokio::test]
    async fn a_full_server_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let (me, friend) = (Identity::generate(), Identity::generate().peer_id());
        let config = NodeConfig::new(dir.path().join("state"), dir.path().join("in"));
        let node = NodeBuilder::new(me.clone(), config)
            .transport(Arc::new(MemNetwork::new().transport("a")))
            .start()
            .await
            .unwrap();
        for n in 0..5 {
            let file = dir.path().join(n.to_string());
            std::fs::write(&file, "a").unwrap();
            let sent = node.send(friend, vec![file], SendOptions::default());
            sent.await.unwrap();
        }
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/v2/ws", server.local_addr().unwrap());
        let mut config = HubConfig::default();
        // One address has half of them.
        config.limits.mailbox_max_items = 4;
        let _server = hub(server, config);
        let client = RendezvousClient::connect(&url, me).await.unwrap();
        let all = [(url.clone(), client)];
        let cfg = MailboxSection {
            enabled: true,
            offline_after_secs: 0,
            ..Default::default()
        };
        let (mut sent, mut later) = (Sent::new(), Later::default());
        for round in 0..20 {
            let more = deposit(&node, &all, &cfg, &mut sent, &mut later).await;
            assert_eq!((more, sent.len()), (round == 0, 2));
            // It was only asked once, and not for each of them.
            let waits: Vec<_> = later.0.values().map(|(_, wait)| wait.as_secs()).collect();
            assert_eq!(waits, [60]);
        }
        let soon = |later: &mut Later| later.0.values_mut().for_each(|w| w.0 = Instant::now());
        for wait in [120, 240] {
            soon(&mut later);
            deposit(&node, &all, &cfg, &mut sent, &mut later).await;
            assert!(later.0.values().all(|w| w.1.as_secs() == wait));
        }
        // As if they had taken those. With 0.2 they may not remember.
        sent.values_mut()
            .for_each(|on| *on = BTreeMap::from([(url.clone(), 1)]));
        soon(&mut later);
        assert!(!deposit(&node, &all, &cfg, &mut sent, &mut later).await);
        node.set_peer(friend, |p| p.cuts = true).unwrap();
        soon(&mut later);
        assert!(deposit(&node, &all, &cfg, &mut sent, &mut later).await);
    }

    /// Ideally something left for a device is wherever that may look, as soon
    /// as that's there, and once. Here one of two servers comes late.
    #[tokio::test]
    async fn every_server_gets_it_once() {
        let dir = tempfile::tempdir().unwrap();
        let (me, friend) = (Identity::generate(), Identity::generate());
        let config = NodeConfig::new(dir.path().join("state"), dir.path().join("in"));
        let node = NodeBuilder::new(me.clone(), config)
            .transport(Arc::new(MemNetwork::new().transport("a")))
            .start()
            .await
            .unwrap();
        let file = dir.path().join("a");
        std::fs::write(&file, "a").unwrap();
        let to = friend.peer_id();
        let id = node.send(to, vec![file], SendOptions::default()).await;
        let id = id.unwrap();

        let (one, late) = (
            TcpListener::bind("127.0.0.1:0"),
            TcpListener::bind("127.0.0.1:0"),
        );
        let (one, late) = (one.await.unwrap(), late.await.unwrap());
        let at = [&one, &late].map(|l| l.local_addr().unwrap());
        let urls = at.map(|at| format!("ws://{at}/v2/ws"));
        let client = |who: &Identity| {
            urls.clone().map(|url| {
                let mut config = ClientConfig::new(&url);
                config.reconnect_base = Duration::from_millis(20);
                config.reconnect_max = Duration::from_millis(50);
                (url, RendezvousClient::start(config, who.clone()).unwrap())
            })
        };
        drop(late);
        let _one = hub(one, HubConfig::default());
        let (mine, theirs) = (client(&me), client(&friend));
        let cfg = MailboxSection {
            enabled: true,
            offline_after_secs: 0,
            ..Default::default()
        };
        let (mut sent, mut later) = (Sent::new(), Later::default());
        let mut rounds = 0;
        let mut _late = None;
        while sent.get(&id).is_none_or(|all| all.len() < 2) {
            deposit(&node, &mine, &cfg, &mut sent, &mut later).await;
            if _late.is_none() && sent.contains_key(&id) {
                assert!(sent[&id].keys().eq([&urls[0]]));
                let at = TcpListener::bind(at[1]).await.unwrap();
                _late = Some(hub(at, HubConfig::default()));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            rounds += 1;
            assert!(rounds < 200);
        }
        assert!(!deposit(&node, &mine, &cfg, &mut sent, &mut later).await);
        for (url, client) in &theirs {
            while !client.is_connected() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(client.mailbox_list().await.unwrap().len(), 1, "{url}");
        }

        // It's remembered. Older versions didn't note until when.
        let file = serde_json::to_vec(&sent).unwrap();
        assert_eq!(read_sent(&file, &mine), sent);
        let old = serde_json::to_vec(&[id]).unwrap();
        let mut old = read_sent(&old, &mine);
        assert!(old[&id].keys().eq(sent[&id].keys()));
        // What the server has thrown away by now is left there again.
        node.set_peer(to, |p| p.cuts = true).unwrap();
        assert!(deposit(&node, &mine, &cfg, &mut old, &mut later).await);
        assert!(!deposit(&node, &mine, &cfg, &mut old, &mut later).await);
        let sender = node;

        // Who can't take it now doesn't lose it.
        let start = |name: &str, most| {
            let dir = dir.path().join(name);
            let mut config = NodeConfig::new(dir.join("state"), dir.join("in"));
            config.max_pending_offers_per_peer = most;
            let node = NodeBuilder::new(friend.clone(), config);
            node.transport(Arc::new(MemNetwork::new().transport("b")))
                .start()
        };
        let there = &theirs[0].1;
        let count = async || there.mailbox_list().await.unwrap().len();
        assert_eq!(count().await, 1, "in place of the one before");
        let full = start("full", 0).await.unwrap();
        fetch(&full, there, &cfg, &mut Held::default()).await;
        assert_eq!(count().await, 1);
        let node = start("friend", 16).await.unwrap();
        node.shutdown();
        let mut held = Held::default();
        fetch(&node, there, &cfg, &mut held).await;
        assert_eq!((count().await, held.later.len()), (1, 1));
        let node = start("friend", 16).await.unwrap();
        fetch(&node, there, &cfg, &mut held).await;
        assert_eq!(count().await, 1, "not at once again");
        // One that's too large isn't thrown away, and the user is told once.
        let small = MailboxSection {
            max_bytes: 10,
            ..cfg.clone()
        };
        let (mut held, mut events) = (Held::default(), node.subscribe());
        let mut told = || {
            let all = std::iter::from_fn(|| events.try_recv().ok());
            all.filter(|e| matches!(e, fileshare_core::engine::Event::Warning { .. }))
                .count()
        };
        let known = |p: &mut PeerEntry| (p.verified, p.last_seen) = (true, 1);
        node.set_peer(me.peer_id(), known).unwrap();
        for _ in 0..2 {
            fetch(&node, there, &small, &mut held).await;
        }
        assert_eq!((count().await, told()), (1, 1));
        fetch(&node, there, &cfg, &mut held).await;
        assert_eq!(count().await, 0);
        assert_eq!(node.transfers().len(), 1);
        // Of a stranger's the user hears nothing.
        let stranger = |p: &mut PeerEntry| (p.verified, p.added) = (false, Some(false));
        node.set_peer(me.peer_id(), stranger).unwrap();
        assert!(deposit(&sender, &mine, &cfg, &mut Sent::new(), &mut later).await);
        assert_eq!(count().await, 1);
        fetch(&node, there, &small, &mut held).await;
        assert_eq!((count().await, told()), (0, 0));
    }
}
