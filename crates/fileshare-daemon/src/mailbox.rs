//! Offline delivery of tiny transfers through rendezvous-server mailboxes.
//!
//! Outgoing: an offer whose peer has been unreachable for a while, and that
//! fits the configured size, is sealed to the peer's device key
//! ([`Node::seal_outgoing`]) and deposited in every reachable mailbox. The
//! offer stays live, so a later direct connection still completes it.
//!
//! Incoming: our mailbox is polled; each box is imported as a normal offer
//! ([`Node::import_sealed`]) that needs the user's consent (or a trusted
//! contact's auto-accept) like any other.

use crate::{
    config::{DaemonConfig, MailboxSection},
    plugins::RendezvousHandle,
};
#[cfg(feature = "rendezvous")]
use fileshare_core::Error;
use fileshare_core::{
    engine::Node,
    manifest::TransferId,
    store::{write_atomic, Status},
    wire::Role,
};
use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::sync::watch;

/// Run the mailbox while `mailbox.enabled` is on. The setting is read on
/// every round, so turning it on or off (e.g. from the app's settings)
/// takes effect without a restart.
pub fn spawn(
    node: Node,
    clients: Vec<RendezvousHandle>,
    cfg: Arc<RwLock<DaemonConfig>>,
    state_dir: PathBuf,
    mut shutdown: watch::Receiver<bool>,
) {
    let sent_path = state_dir.join("mailbox-sent.json");
    let mut sent: HashSet<TransferId> = std::fs::read(&sent_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    tokio::spawn(async move {
        let mut warned = false;
        loop {
            let mb: MailboxSection = cfg.read().unwrap().mailbox.clone();
            if mb.enabled && clients.is_empty() && !warned {
                tracing::warn!("mailbox.enabled=true but no rendezvous servers are configured");
                warned = true;
            }
            if mb.enabled && !clients.is_empty() {
                for c in &clients {
                    fetch(&node, c, &mb).await;
                }
                if deposit(&node, &clients, &mb, &mut sent).await {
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
    });
}

#[cfg(feature = "rendezvous")]
async fn fetch(node: &Node, c: &RendezvousHandle, cfg: &MailboxSection) {
    let items = match c.mailbox_list().await {
        Ok(items) => items,
        Err(e) => {
            tracing::debug!("mailbox list failed: {e}");
            return;
        }
    };
    for item in items {
        if item.size > cfg.max_bytes {
            tracing::warn!(mid = %item.mid, size = item.size, "dropping oversized mailbox item");
            let _ = c.mailbox_delete(&item.mid).await;
            continue;
        }
        let data = match c.mailbox_get(&item.mid).await {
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
            Err(Error::Io(e)) => {
                tracing::warn!(mid = %item.mid, "cannot store mailbox item yet: {e}");
                continue; // keep it for the next poll
            }
            Err(e) => {
                tracing::warn!(mid = %item.mid, from = %data.from, "rejected mailbox item: {e}")
            }
        }
        let _ = c.mailbox_delete(&item.mid).await;
    }
}

#[cfg(not(feature = "rendezvous"))]
async fn fetch(_: &Node, _: &RendezvousHandle, _: &MailboxSection) {}

/// Seal and deposit stale offers to unreachable peers. Returns whether the
/// set of sealed transfers changed.
async fn deposit(
    node: &Node,
    clients: &[RendezvousHandle],
    cfg: &MailboxSection,
    sent: &mut HashSet<TransferId>,
) -> bool {
    let now = fileshare_core::store::now_secs();
    let mut changed = false;
    let live: HashSet<TransferId> = node.transfers().iter().map(|t| t.id).collect();
    let before = sent.len();
    sent.retain(|id| live.contains(id));
    changed |= sent.len() != before;
    for t in node.transfers() {
        if t.role != Role::Sender
            || t.status != Status::Offered
            || t.preparing.is_some()
            || sent.contains(&t.id)
            || t.bytes_total as usize > cfg.max_bytes
            || now.saturating_sub(t.created_at) < cfg.offline_after_secs
            || node.is_connected(&t.peer)
        {
            continue;
        }
        let boxed = match node.seal_outgoing(t.id, cfg.max_bytes).await {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!(id = %t.id, "not sealing for mailbox: {e}");
                continue;
            }
        };
        if put_any(clients, &t, &boxed, cfg.ttl_secs).await {
            tracing::info!(id = %t.id, peer = %t.peer, bytes = boxed.len(), "deposited sealed transfer in mailbox");
            sent.insert(t.id);
            changed = true;
        }
    }
    changed
}

#[cfg(feature = "rendezvous")]
async fn put_any(
    clients: &[RendezvousHandle],
    t: &fileshare_core::engine::TransferSummary,
    boxed: &[u8],
    ttl: u64,
) -> bool {
    let mut ok = false;
    for c in clients {
        match c.mailbox_put(t.peer, boxed, ttl).await {
            Ok(()) => ok = true,
            Err(e) => tracing::debug!(id = %t.id, "mailbox put failed: {e}"),
        }
    }
    ok
}

#[cfg(not(feature = "rendezvous"))]
async fn put_any(
    _: &[RendezvousHandle],
    _: &fileshare_core::engine::TransferSummary,
    _: &[u8],
    _: u64,
) -> bool {
    false
}
