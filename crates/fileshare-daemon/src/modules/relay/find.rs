//! Finding peer relays in the public directory: with `find_relays`, the daemon
//! lists relays in the DHT directory, reads each one's challenge, and keeps up
//! to `max_relays` that accept it (open, or trusting an issuer of one of our
//! passes). Their addresses, pinned to their keys, go into our peer record.

use crate::{config::DaemonConfig, modules::discovery::LanHandle};
use fileshare_core::{
    engine::Node, id::PeerId, retry::Backoff, store::now_secs, transport::Address, Identity,
};
use fileshare_rendezvous::{
    pool::{describe_relay_pinned, RelayPool, RelayTarget},
    proto::{Limits, RelayAccess},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

/// How often the relays in use are asked whether they still take us.
const CHECK_EVERY: Duration = Duration::from_secs(60);
/// How often one may not answer in a row: it may be our own network.
const MAY_MISS: u8 = 3;
/// While there are too few, more are looked for every so often: at first, and
/// after a while.
const FIND_AFTER: [Duration; 2] = [Duration::from_secs(60), Duration::from_secs(30 * 60)];
const MAX_DISCOVERED: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredRelay {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<PeerId>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub access: String,
    pub source: String,
    pub last_seen: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ServeState {
    pub mode: String,
    pub relay_id: String,
    pub listening: Option<String>,
    pub public_url: Option<String>,
    /// `wss://…#<relay id>`, for `relay.use_relays` on other devices.
    pub share: Option<String>,
    pub reachable: Option<bool>,
    pub advertised: bool,
    pub error: Option<String>,
    /// Relays we found in the directory and use.
    pub using: Vec<String>,
    /// Relays discovered from DHT, Nostr, LAN, and verified contacts.
    pub discovered: Vec<DiscoveredRelay>,
}

#[derive(Clone, Default)]
pub struct ServeStatus(Arc<Mutex<ServeState>>);

impl ServeStatus {
    pub fn snapshot(&self) -> ServeState {
        self.0.lock().unwrap().clone()
    }
    pub(super) fn update(&self, f: impl FnOnce(&mut ServeState)) {
        f(&mut self.0.lock().unwrap())
    }
    pub fn record_discovered(&self, entry: DiscoveredRelay) {
        self.update(|s| {
            let key = entry.peer_id;
            let same = |d: &&mut DiscoveredRelay| {
                d.url == entry.url || (key.is_some() && d.peer_id == key)
            };
            if let Some(prev) = s.discovered.iter_mut().find(same) {
                *prev = entry;
            } else {
                s.discovered.push(entry);
            }
            if s.discovered.len() > MAX_DISCOVERED {
                s.discovered.sort_by_key(|a| std::cmp::Reverse(a.last_seen));
                s.discovered.truncate(MAX_DISCOVERED);
            }
        });
    }
    pub fn discovered(&self) -> Vec<DiscoveredRelay> {
        self.0.lock().unwrap().discovered.clone()
    }
}

pub(super) fn access_label(a: RelayAccess) -> &'static str {
    match a {
        RelayAccess::Open => "open",
        RelayAccess::Allowlist => "allowlist",
        RelayAccess::Pass => "pass",
    }
}

struct Candidate {
    primary: String,
    fallback: Option<String>,
    expected: Option<PeerId>,
    source: &'static str,
    hinted_groups: Vec<String>,
}

/// Discover candidate relays across Mainline DHT (global + subscribed groups),
/// Nostr (`kind: 30079`), LAN beacons, and verified contacts' addresses, probe
/// them with pinning checks, and record results into `status`.
pub async fn discover_once(
    cfg: &DaemonConfig,
    identity: &Identity,
    node: Option<&Node>,
    lan: Option<&LanHandle>,
    status: &ServeStatus,
) -> Vec<DiscoveredRelay> {
    #[cfg(feature = "discovery-mainline")]
    let dir = directory(cfg);
    #[cfg(feature = "discovery-mainline")]
    let probed = discover_inner(cfg, identity, node, lan, dir.as_ref(), status).await;
    #[cfg(not(feature = "discovery-mainline"))]
    let probed = discover_inner(cfg, identity, node, lan, status).await;
    let _ = probed;
    status.discovered()
}

#[cfg(feature = "discovery-mainline")]
pub(super) fn directory(
    cfg: &DaemonConfig,
) -> Option<fileshare_discovery::relay_directory::RelayDirectory> {
    let config = crate::modules::discovery::settings(cfg).mainline;
    fileshare_discovery::relay_directory::RelayDirectory::new(&config)
        .map_err(|e| tracing::warn!("relay directory unavailable: {e}"))
        .ok()
}

async fn discover_inner(
    cfg: &DaemonConfig,
    identity: &Identity,
    node: Option<&Node>,
    lan: Option<&LanHandle>,
    #[cfg(feature = "discovery-mainline")] directory: Option<
        &fileshare_discovery::relay_directory::RelayDirectory,
    >,
    status: &ServeStatus,
) -> Vec<(DiscoveredRelay, Limits)> {
    #[cfg(not(feature = "discovery-lan"))]
    let _ = lan;
    #[cfg(not(any(feature = "discovery-mainline", feature = "discovery-nostr")))]
    let _ = cfg;
    let mut candidates: HashMap<String, Candidate> = HashMap::new();
    let mut push = |primary: String,
                    fallback: Option<String>,
                    expected: Option<PeerId>,
                    source: &'static str,
                    groups: Vec<String>| {
        candidates
            .entry(primary.clone())
            .and_modify(|c| {
                for g in &groups {
                    if !c.hinted_groups.contains(g) {
                        c.hinted_groups.push(g.clone());
                    }
                }
                if c.expected.is_none() {
                    c.expected = expected;
                }
            })
            .or_insert(Candidate {
                primary,
                fallback,
                expected,
                source,
                hinted_groups: groups,
            });
    };

    // 1. BitTorrent Mainline DHT global + subscribed groups.
    #[cfg(feature = "discovery-mainline")]
    if let Some(dir) = directory {
        for ep in dir.find(48, Duration::from_secs(10)).await {
            push(
                format!("wss://{ep}/v2/ws"),
                Some(format!("ws://{ep}/v2/ws")),
                None,
                "dht",
                Vec::new(),
            );
        }
        for g in &cfg.relay.relay_groups {
            for ep in dir.find_group(g, 24, Duration::from_secs(6)).await {
                push(
                    format!("wss://{ep}/v2/ws"),
                    Some(format!("ws://{ep}/v2/ws")),
                    None,
                    "dht",
                    vec![g.clone()],
                );
            }
        }
    }

    // 2. Nostr relay announcements (`kind: 30079`) global + subscribed groups.
    #[cfg(feature = "discovery-nostr")]
    {
        let nostr = crate::modules::discovery::nostr_relays(cfg);
        let all = fileshare_discovery::nostr::query_relay_announcements(&nostr, None, 32);
        for ann in all.await {
            for u in ann.urls {
                push(u, None, Some(ann.peer), "nostr", ann.groups.clone());
            }
        }
        for g in &cfg.relay.relay_groups {
            let of = fileshare_discovery::nostr::query_relay_announcements(&nostr, Some(g), 16);
            for ann in of.await {
                let mut groups = ann.groups.clone();
                if !groups.contains(g) {
                    groups.push(g.clone());
                }
                for u in ann.urls {
                    push(u, None, Some(ann.peer), "nostr", groups.clone());
                }
            }
        }
    }

    // 3. LAN relay beacons.
    #[cfg(feature = "discovery-lan")]
    if let Some(lan_disc) = lan {
        for ann in lan_disc.discover_relays(Duration::from_millis(600)).await {
            for u in ann.urls {
                push(u, None, Some(ann.peer), "lan", ann.groups.clone());
            }
        }
    }

    // 4. Verified contacts' advertised relay addresses.
    if let Some(n) = node {
        for peer in n.peers() {
            if !peer.verified {
                continue;
            }
            for addr in &peer.addresses {
                if let Ok(t) = RelayTarget::parse(addr) {
                    push(t.ws_url(), None, t.relay, "contact", Vec::new());
                }
            }
        }
    }

    let self_id = identity.peer_id();
    let list: Vec<Candidate> = candidates.into_values().collect();
    // One has several addresses: the one that answers first is the best.
    let mut probed: Vec<(DiscoveredRelay, Limits)> = Vec::new();
    let mut add = |entry: DiscoveredRelay, limits| {
        if !probed.iter().any(|(p, _)| p.peer_id == entry.peer_id) {
            status.record_discovered(entry.clone());
            probed.push((entry, limits));
        }
    };
    let mut set: tokio::task::JoinSet<Option<(DiscoveredRelay, Limits)>> =
        tokio::task::JoinSet::new();
    for c in list {
        while set.len() >= 8 {
            if let Some(Ok(Some((entry, limits)))) = set.join_next().await {
                add(entry, limits);
            }
        }
        set.spawn(async move {
            let (url, (key, limits)) =
                match describe_relay_pinned(&c.primary, c.expected, Duration::from_secs(3)).await {
                    Ok(res) => (c.primary, res),
                    Err(_) => match c.fallback {
                        Some(fb) => {
                            match describe_relay_pinned(&fb, c.expected, Duration::from_secs(3))
                                .await
                            {
                                Ok(res) => (fb, res),
                                Err(_) => return None,
                            }
                        }
                        None => return None,
                    },
                };
            if key == self_id || limits.relay_bytes_per_sec == 0 {
                return None;
            }
            let mut groups = limits.groups.clone();
            for g in c.hinted_groups {
                if !groups.contains(&g) {
                    groups.push(g);
                }
            }
            let entry = DiscoveredRelay {
                url,
                peer_id: Some(key),
                groups,
                access: access_label(limits.relay_access).to_string(),
                source: c.source.to_string(),
                last_seen: now_secs(),
            };
            Some((entry, limits))
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some((entry, limits))) = res {
            add(entry, limits);
        }
    }
    probed
}

/// A relay that was found, and that we can be reached through.
struct InUse {
    url: String,
    key: PeerId,
    address: Address,
    /// How often it didn't answer in a row.
    missed: u8,
}

/// Keep up to `relay.max_relays` relays from the directory that accept us.
pub async fn find(
    cfg: Arc<RwLock<DaemonConfig>>,
    identity: Identity,
    pool: RelayPool,
    node: Node,
    lan: Option<LanHandle>,
    status: ServeStatus,
    mut shut: watch::Receiver<bool>,
) {
    if !cfg.read().unwrap().relay.find_relays {
        return;
    }
    #[cfg(feature = "discovery-mainline")]
    let directory = directory(&cfg.read().unwrap().clone());
    let mut using: Vec<InUse> = Vec::new();
    let mut searches = Backoff::new(FIND_AFTER[0], FIND_AFTER[1]);
    // Give what else starts a moment.
    let mut search_at = Instant::now() + Duration::from_secs(3);
    loop {
        let mut next = Instant::now() + CHECK_EVERY;
        // In the past if there were enough of them by then.
        if search_at > Instant::now() {
            next = next.min(search_at);
        }
        tokio::select! {
            _ = shut.changed() => return,
            _ = tokio::time::sleep_until(next) => {}
        }
        let (cfg_snap, max, passes) = {
            let c = cfg.read().unwrap().clone();
            let p = super::parse_passes(&c.relay.passes, &identity);
            let max = c.relay.max_relays;
            (c, max, p)
        };
        // Drop relays that went away or stopped accepting us.
        let mut changed = false;
        let mut kept = Vec::new();
        for mut relay in using.drain(..) {
            let clients = pool.home_clients();
            let client = clients.into_iter().find(|c| c.url() == relay.url);
            let usage = match client {
                Some(c) => c.relay_usage().await.ok(),
                None => None,
            };
            relay.missed = match usage {
                Some(u) if u.authorized => 0,
                Some(_) => MAY_MISS,
                None => relay.missed + 1,
            };
            if relay.missed < MAY_MISS {
                kept.push(relay);
            } else {
                pool.remove(&relay.url);
                node.remove_advertised_address(&relay.address);
                changed = true;
            }
        }
        using = kept;
        if changed {
            searches.reset();
            search_at = Instant::now();
        }
        if using.len() < max && Instant::now() >= search_at {
            #[cfg(feature = "discovery-mainline")]
            let found = discover_inner(
                &cfg_snap,
                &identity,
                Some(&node),
                lan.as_ref(),
                directory.as_ref(),
                &status,
            )
            .await;
            #[cfg(not(feature = "discovery-mainline"))]
            let found =
                discover_inner(&cfg_snap, &identity, Some(&node), lan.as_ref(), &status).await;

            let now = now_secs();
            for (entry, limits) in found {
                if using.len() >= max {
                    break;
                }
                let new = |key: &PeerId| !using.iter().any(|u| u.key == *key);
                let Some(key) = entry.peer_id.filter(new) else {
                    continue;
                };
                let worth_trying = match limits.relay_access {
                    RelayAccess::Open => true,
                    RelayAccess::Pass => passes.iter().any(|p| {
                        limits.pass_issuers.contains(&p.body.issuer)
                            && p.body
                                .group
                                .as_ref()
                                .is_none_or(|g| limits.groups.contains(g))
                            && now < p.body.not_after
                    }),
                    RelayAccess::Allowlist => true,
                };
                if !worth_trying {
                    continue;
                }
                let Ok(client) = pool.add_home(&entry.url, Some(key)) else {
                    continue;
                };
                let usage = tokio::time::timeout(Duration::from_secs(8), async {
                    for _ in 0..16 {
                        if client.limits().is_some() {
                            return client.relay_usage().await.ok();
                        }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    None
                })
                .await
                .ok()
                .flatten();
                if usage.is_some_and(|u| u.authorized) {
                    let addr = pool.address_via(&client);
                    node.add_advertised_address(addr.clone());
                    tracing::info!(url = %entry.url, relay = %key, source = %entry.source, "using discovered relay");
                    using.push(InUse {
                        url: entry.url,
                        key,
                        address: addr,
                        missed: 0,
                    });
                    changed = true;
                } else {
                    pool.remove(&entry.url);
                }
            }
            search_at = Instant::now() + searches.next_delay();
        }
        if changed {
            node.announce().await;
        }
        status.update(|s| s.using = using.iter().map(|u| u.url.clone()).collect());
    }
}
