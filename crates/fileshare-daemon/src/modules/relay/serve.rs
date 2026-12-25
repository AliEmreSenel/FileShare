//! Peer relays: serving as one, and finding others in the public directory.
//!
//! **Serving.** The daemon runs the same hub as the server, under its own
//! device key, on `relay.listen`. With `serve = "auto"` it asks its
//! rendezvous server to dial back (after trying a router port mapping) and
//! only advertises the relay once that works. The default policy relays only
//! for peers holding a pass this device issued, at a modest bandwidth cap.
//!
//! **Finding.** With `find_relays`, the daemon lists relays in the DHT
//! directory, reads each one's challenge, and keeps up to `max_relays` that
//! accept it (open, or trusting an issuer of one of our passes). Their
//! addresses, pinned to their keys, go into our peer record.

use crate::{
    config::{DaemonConfig, RelayServe},
    modules::discovery::LanHandle,
};
use fileshare_core::{engine::Node, id::PeerId, store::now_secs, Identity};
use fileshare_rendezvous::{
    client::RendezvousClient,
    pool::{describe_relay_pinned, RelayPool, RelayTarget},
    proto::{Limits, RelayAccess},
    quic::{bind_quic_server, serve_quic, serve_tls_ws_listener, server_tls_config},
    server::{Hub, HubConfig, RelayPolicyConfig},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::sync::watch;

const REANNOUNCE: Duration = Duration::from_secs(20 * 60);
const FIND_EVERY: Duration = Duration::from_secs(30 * 60);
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
    fn update(&self, f: impl FnOnce(&mut ServeState)) {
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

fn hub_config(cfg: &DaemonConfig, me: &Identity) -> Result<HubConfig, String> {
    let policy: RelayPolicyConfig = toml::Value::Table(cfg.relay.policy.clone())
        .try_into()
        .map_err(|e| format!("invalid [relay.policy]: {e}"))?;
    Ok(HubConfig {
        limits: Limits {
            relay_bytes_per_sec: cfg.relay.bytes_per_sec,
            relay_max_channels: cfg.relay.max_channels,
            mailbox_max_bytes: 0,
            mailbox_max_items: 0,
            ..Limits::default()
        },
        relay_enabled: true,
        mailbox_enabled: false,
        max_total_connections: 512,
        max_connections_per_ip: 16,
        max_total_records: 10_000,
        relay: policy.to_policy(me.peer_id())?,
        ..HubConfig::default()
    })
}

fn access_label(a: RelayAccess) -> &'static str {
    match a {
        RelayAccess::Open => "open",
        RelayAccess::Allowlist => "allowlist",
        RelayAccess::Pass => "pass",
    }
}

/// Where others find this relay.
#[cfg(any(feature = "discovery-nostr", feature = "discovery-lan"))]
fn announce_urls(public_url: Option<&str>, listen: Option<SocketAddr>) -> Vec<String> {
    let public = public_url.map(str::trim).filter(|u| {
        let schemes = ["wss://", "ws://", "quic://"];
        schemes.iter().any(|s| u.starts_with(s))
    });
    if let Some(u) = public {
        return vec![u.to_string()];
    }
    let Some(addr) = listen else {
        return Vec::new();
    };
    let ips = match addr.ip() {
        // All of ours, the one the system prefers first.
        ip if ip.is_unspecified() => {
            let all = fileshare_core::interface::interfaces()
                .into_iter()
                .flat_map(|i| i.ips);
            all.filter(|ip| ip.is_ipv4() || addr.is_ipv6()).collect()
        }
        ip => vec![ip],
    };
    let at = ips.into_iter().map(|ip| SocketAddr::new(ip, addr.port()));
    let urls = at.map(|a| format!("wss://{a}/v2/ws"));
    urls.take(fileshare_discovery::MAX_RELAY_URLS).collect()
}

/// Start serving per `relay.serve`. The status handle also reports
/// directory relays in use.
pub async fn start(
    cfg: Arc<RwLock<DaemonConfig>>,
    identity: Identity,
    pool: Option<RelayPool>,
    lan: Option<LanHandle>,
    shut: watch::Receiver<bool>,
) -> ServeStatus {
    let snapshot = cfg.read().unwrap().clone();
    let mode = snapshot.relay.serve;
    let status = ServeStatus::default();
    status.update(|s| {
        s.mode = format!("{mode:?}").to_lowercase();
        s.relay_id = identity.peer_id().to_string();
    });
    if mode == RelayServe::Off {
        return status;
    }
    let hub_cfg = match hub_config(&snapshot, &identity) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("not serving as a relay: {e}");
            status.update(|s| s.error = Some(e));
            return status;
        }
    };
    let listener = match tokio::net::TcpListener::bind(snapshot.relay.listen).await {
        Ok(l) => l,
        Err(e) => {
            let e = format!("cannot listen on {}: {e}", snapshot.relay.listen);
            tracing::warn!("not serving as a relay: {e}");
            status.update(|s| s.error = Some(e));
            return status;
        }
    };
    let local = listener.local_addr().ok();
    let policy_groups = hub_cfg.relay.groups.clone();
    let policy_access = hub_cfg.relay.access;
    let hub = Hub::new(identity.clone(), hub_cfg);
    let mut sans = Vec::new();
    if let Some(addr) = local {
        sans.push(addr.ip().to_string());
    }
    if let Some(pub_url) = snapshot.relay.public_url.as_deref() {
        let rest = pub_url.split_once("://").map(|(_, r)| r).unwrap_or(pub_url);
        let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = auth
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(auth)
            .trim_start_matches('[')
            .trim_end_matches(']');
        if !host.is_empty() {
            sans.push(host.to_string());
        }
    }
    let tls = match server_tls_config(&identity, &sans, None) {
        Ok(cfg) => cfg,
        Err(e) => {
            let e = format!("cannot initialize peer relay TLS certificate: {e}");
            tracing::warn!("not serving as a relay: {e}");
            status.update(|s| s.error = Some(e));
            return status;
        }
    };
    let shut_srv = shut.clone();
    let hub_srv = hub.clone();
    tokio::spawn(async move {
        serve_tls_ws_listener(listener, tls, hub_srv.clone(), shut_srv).await;
        hub_srv.shutdown();
    });
    if let Some(udp_addr) = local {
        match bind_quic_server(udp_addr, &identity, &sans) {
            Ok(ep) => {
                let shut_q = shut.clone();
                let hub_q = hub.clone();
                tokio::spawn(async move {
                    serve_quic(ep, hub_q, shut_q).await;
                });
            }
            Err(e) => {
                tracing::debug!(bind = %udp_addr, "peer relay QUIC UDP socket not bound: {e}");
            }
        }
    }
    tracing::info!(listen = ?local, policy = ?policy_access, groups = ?policy_groups, "serving as a TLS/QUIC peer relay");
    status.update(|s| s.listening = local.map(|a| a.to_string()));

    let homes = pool.map(|p| p.home_clients()).unwrap_or_default();
    let st = status.clone();
    tokio::spawn(advertise_loop(
        snapshot,
        identity,
        homes,
        local,
        policy_groups,
        policy_access,
        lan,
        st,
        shut,
    ));
    status
}

#[allow(clippy::too_many_arguments)]
async fn advertise_loop(
    cfg: DaemonConfig,
    identity: Identity,
    homes: Vec<RendezvousClient>,
    local: Option<SocketAddr>,
    policy_groups: Vec<String>,
    policy_access: RelayAccess,
    lan: Option<LanHandle>,
    status: ServeStatus,
    mut shut: watch::Receiver<bool>,
) {
    let port = local.map(|a| a.port()).unwrap_or(0);
    #[cfg(not(feature = "discovery-lan"))]
    let _ = &lan;
    let _ = (&policy_groups, policy_access);
    #[cfg(feature = "nat")]
    let _mapping =
        fileshare_nat::port_mapping::RouterMapping::start_tcp(port, "FileShare relay").ok();
    #[cfg(feature = "discovery-mainline")]
    let directory = if cfg.relay.advertise {
        fileshare_discovery::relay_directory::RelayDirectory::new()
            .map_err(|e| tracing::warn!("relay directory unavailable: {e}"))
            .ok()
    } else {
        None
    };
    // Give the rendezvous sessions and the port mapping a moment.
    let mut delay = Duration::from_secs(5);
    loop {
        tokio::select! {
            _ = shut.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        delay = REANNOUNCE;

        let mut reachable = None;
        let mut public_url = cfg.relay.public_url.clone();
        for c in &homes {
            match c.probe(port).await {
                Ok((url, key)) if key == identity.peer_id() => {
                    reachable = Some(true);
                    public_url.get_or_insert(url);
                    break;
                }
                Ok((url, key)) => {
                    tracing::warn!(%url, %key, "relay probe reached someone else");
                    reachable = Some(false);
                }
                Err(e) => {
                    tracing::info!("relay not reachable from {}: {e}", c.url());
                    reachable = Some(false);
                }
            }
        }
        let advertise = match cfg.relay.serve {
            RelayServe::On => true,
            _ => reachable == Some(true),
        };
        #[allow(unused_mut)]
        let mut advertised = false;
        if advertise && cfg.relay.advertise {
            #[cfg(feature = "discovery-mainline")]
            if let Some(dir) = &directory {
                match dir.announce(port).await {
                    Ok(()) => advertised = true,
                    Err(e) => tracing::info!("relay directory announce failed: {e}"),
                }
                for g in &policy_groups {
                    if let Err(e) = dir.announce_group(g, port).await {
                        tracing::debug!(group = %g, "relay group announce failed: {e}");
                    } else {
                        advertised = true;
                    }
                }
            }

            #[cfg(any(feature = "discovery-nostr", feature = "discovery-lan"))]
            {
                let urls = announce_urls(public_url.as_deref(), local);
                if !urls.is_empty() {
                    let now = now_secs();
                    let ann = fileshare_discovery::RelayAnnouncement {
                        peer: identity.peer_id(),
                        urls,
                        groups: policy_groups.clone(),
                        access: access_label(policy_access).to_string(),
                        ts: now,
                        expires_at: now + fileshare_discovery::RELAY_ANNOUNCE_TTL_SECS,
                    };
                    if let Ok(signed) = ann.sign(&identity) {
                        #[cfg(feature = "discovery-nostr")]
                        if !cfg.discovery.nostr_relays.is_empty()
                            && fileshare_discovery::nostr::publish_relay_announcement(
                                &cfg.discovery.nostr_relays,
                                &identity,
                                &signed,
                            )
                            .await
                            .is_ok()
                        {
                            advertised = true;
                        }
                        #[cfg(feature = "discovery-lan")]
                        if let Some(ref lan_disc) = lan {
                            if lan_disc.announce_relay(signed).await.is_ok() {
                                advertised = true;
                            }
                        }
                    }
                }
            }
        }
        let _ = advertise;
        let share = public_url
            .as_ref()
            .map(|u| format!("{u}#{}", identity.peer_id()));
        status.update(|s| {
            s.reachable = reachable;
            s.public_url = public_url.clone();
            s.share = share;
            s.advertised = advertised;
            s.error = None;
        });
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
    let dir = fileshare_discovery::relay_directory::RelayDirectory::new().ok();
    #[cfg(feature = "discovery-mainline")]
    let probed = discover_inner(cfg, identity, node, lan, dir.as_ref(), status).await;
    #[cfg(not(feature = "discovery-mainline"))]
    let probed = discover_inner(cfg, identity, node, lan, status).await;
    let _ = probed;
    status.discovered()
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
    if !cfg.discovery.nostr_relays.is_empty() {
        for ann in fileshare_discovery::nostr::query_relay_announcements(
            &cfg.discovery.nostr_relays,
            None,
            32,
        )
        .await
        {
            for u in ann.urls {
                push(u, None, Some(ann.peer), "nostr", ann.groups.clone());
            }
        }
        for g in &cfg.relay.relay_groups {
            for ann in fileshare_discovery::nostr::query_relay_announcements(
                &cfg.discovery.nostr_relays,
                Some(g),
                16,
            )
            .await
            {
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
    let directory = fileshare_discovery::relay_directory::RelayDirectory::new()
        .map_err(|e| tracing::warn!("relay directory unavailable: {e}"))
        .ok();
    let mut using: Vec<(String, PeerId, fileshare_core::transport::Address)> = Vec::new();
    let mut delay = Duration::from_secs(10);
    loop {
        tokio::select! {
            _ = shut.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        delay = FIND_EVERY;
        let (cfg_snap, max, passes) = {
            let c = cfg.read().unwrap().clone();
            let p = super::parse_passes(&c.relay.passes, &identity);
            let max = c.relay.max_relays;
            (c, max, p)
        };
        // Drop relays that went away or stopped accepting us.
        let mut changed = false;
        let mut kept = Vec::new();
        let mut seen = HashSet::new();
        for (url, key, addr) in using.drain(..) {
            let ok = match pool.home_clients().into_iter().find(|c| c.url() == url) {
                Some(c) => matches!(c.relay_usage().await, Ok(u) if u.authorized),
                None => false,
            };
            if ok {
                seen.insert(key);
                kept.push((url, key, addr));
            } else {
                pool.remove(&url);
                node.remove_advertised_address(&addr);
                changed = true;
            }
        }
        using = kept;
        if using.len() < max {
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
                let Some(key) = entry.peer_id.filter(|key| !seen.contains(key)) else {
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
                    seen.insert(key);
                    using.push((entry.url, key, addr));
                    changed = true;
                } else {
                    pool.remove(&entry.url);
                }
            }
        }
        if changed {
            node.announce().await;
        }
        status.update(|s| s.using = using.iter().map(|(u, ..)| u.clone()).collect());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelayServe;
    use fileshare_rendezvous::client::{ClientConfig, RendezvousClient};

    #[cfg(any(feature = "discovery-nostr", feature = "discovery-lan"))]
    #[test]
    fn says_every_address_it_answers_at() {
        let at = |listen: &str| announce_urls(None, Some(listen.parse().unwrap()));
        assert_eq!(at("[2001:db8::1]:7"), ["wss://[2001:db8::1]:7/v2/ws"]);
        assert_eq!(at("127.0.0.1:7"), ["wss://127.0.0.1:7/v2/ws"]);
        let named = announce_urls(Some(" wss://me.example/v2/ws "), None);
        assert_eq!(named, ["wss://me.example/v2/ws"]);
        let ours: Vec<_> = fileshare_core::interface::interfaces()
            .into_iter()
            .flat_map(|i| i.ips)
            .collect();
        let some = |all: usize| all.min(fileshare_discovery::MAX_RELAY_URLS);
        assert_eq!(at("[::]:7").len(), some(ours.len()));
        let v4 = ours.iter().filter(|ip| ip.is_ipv4());
        assert_eq!(at("0.0.0.0:7").len(), some(v4.count()));
    }

    #[tokio::test]
    async fn peer_relay_serves_tls_wss_and_enforces_pinning() {
        let relay_id = Identity::generate();
        let peer_id = Identity::generate();
        let wrong_id = Identity::generate();

        let mut cfg = DaemonConfig::default();
        cfg.relay.serve = RelayServe::On;
        cfg.relay.listen = "127.0.0.1:0".parse().unwrap();
        cfg.relay.advertise = false;
        cfg.relay
            .policy
            .insert("access".into(), toml::Value::String("open".into()));

        let shared_cfg = Arc::new(RwLock::new(cfg));
        let (shut_tx, shut_rx) = watch::channel(false);
        let status = start(shared_cfg, relay_id.clone(), None, None, shut_rx).await;
        let snapshot = status.snapshot();
        let listen = snapshot.listening.expect("peer relay bound");
        let wss_url = format!("wss://{listen}/v2/ws");

        let mut ok_cfg = ClientConfig::new(&wss_url);
        ok_cfg.expected_server = Some(relay_id.peer_id());
        let client = RendezvousClient::connect_with_config(ok_cfg, peer_id.clone())
            .await
            .expect("pinned peer relay connect succeeds");
        assert_eq!(client.server_peer_id(), Some(relay_id.peer_id()));
        client.shutdown();

        let mut bad_cfg = ClientConfig::new(&wss_url);
        bad_cfg.expected_server = Some(wrong_id.peer_id());
        assert!(
            RendezvousClient::connect_with_config(bad_cfg, peer_id)
                .await
                .is_err(),
            "mismatched peer relay pin must be rejected"
        );

        shut_tx.send_replace(true);
    }
}
