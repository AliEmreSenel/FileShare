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

use crate::config::{DaemonConfig, RelayServe};
use fileshare_core::{engine::Node, Identity};
#[cfg(feature = "discovery-mainline")]
use fileshare_core::transport::Address;
use fileshare_rendezvous::{
    client::RendezvousClient,
    pool::RelayPool,
    proto::Limits,
    server::{axum_handler, Hub, HubConfig, RelayPolicyConfig},
};
#[cfg(feature = "discovery-mainline")]
use fileshare_rendezvous::{pool::describe_relay, proto::RelayAccess};
use serde::Serialize;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::sync::watch;

const REANNOUNCE: Duration = Duration::from_secs(20 * 60);
#[cfg(feature = "discovery-mainline")]
const FIND_EVERY: Duration = Duration::from_secs(30 * 60);

#[derive(Clone, Debug, Default, Serialize)]
pub struct ServeState {
    pub mode: String,
    pub relay_id: String,
    pub listening: Option<String>,
    pub public_url: Option<String>,
    /// `ws://…#<relay id>`, for `relay.use_relays` on other devices.
    pub share: Option<String>,
    pub reachable: Option<bool>,
    pub advertised: bool,
    pub error: Option<String>,
    /// Relays we found in the directory and use.
    pub using: Vec<String>,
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

/// Start serving per `relay.serve`. The status handle also reports
/// directory relays in use.
pub async fn start(
    cfg: Arc<RwLock<DaemonConfig>>,
    identity: Identity,
    pool: Option<RelayPool>,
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
    let hub = Hub::new(identity.clone(), hub_cfg);
    let app = axum::Router::new().route("/v2/ws", axum_handler(hub.clone()));
    let mut shut_srv = shut.clone();
    let hub_srv = hub.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move {
                let _ = shut_srv.changed().await;
                hub_srv.shutdown();
            })
            .await;
    });
    tracing::info!(listen = ?local, policy = ?hub.config().relay.access, "serving as a peer relay");
    status.update(|s| s.listening = local.map(|a| a.to_string()));

    let port = local.map(|a| a.port()).unwrap_or(0);
    let homes = pool.map(|p| p.home_clients()).unwrap_or_default();
    let st = status.clone();
    tokio::spawn(advertise_loop(snapshot, identity, homes, port, st, shut));
    status
}

async fn advertise_loop(
    cfg: DaemonConfig,
    identity: Identity,
    homes: Vec<RendezvousClient>,
    port: u16,
    status: ServeStatus,
    mut shut: watch::Receiver<bool>,
) {
    #[cfg(feature = "nat")]
    let _mapping = fileshare_nat::port_mapping::RouterMapping::start_tcp(port, "FileShare relay").ok();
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
        #[cfg(feature = "discovery-mainline")]
        if advertise {
            if let Some(dir) = &directory {
                match dir.announce(port).await {
                    Ok(()) => advertised = true,
                    Err(e) => tracing::info!("relay directory announce failed: {e}"),
                }
            }
        }
        let _ = advertise;
        let share = public_url.as_ref().map(|u| format!("{u}#{}", identity.peer_id()));
        status.update(|s| {
            s.reachable = reachable;
            s.public_url = public_url.clone();
            s.share = share;
            s.advertised = advertised;
            s.error = None;
        });
    }
}

/// Keep up to `relay.max_relays` relays from the directory that accept us.
pub fn spawn_finder(
    cfg: Arc<RwLock<DaemonConfig>>,
    identity: Identity,
    pool: RelayPool,
    node: Node,
    status: ServeStatus,
    mut shut: watch::Receiver<bool>,
) {
    if !cfg.read().unwrap().relay.find_relays {
        return;
    }
    #[cfg(not(feature = "discovery-mainline"))]
    {
        let _ = (identity, pool, node, status, &mut shut);
        tracing::warn!("relay.find_relays needs the discovery-mainline feature");
    }
    #[cfg(feature = "discovery-mainline")]
    tokio::spawn(async move {
        let directory = match fileshare_discovery::relay_directory::RelayDirectory::new() {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!("relay directory unavailable: {e}");
                return;
            }
        };
        let mut using: Vec<(String, Address)> = Vec::new();
        let mut delay = Duration::from_secs(10);
        loop {
            tokio::select! {
                _ = shut.changed() => return,
                _ = tokio::time::sleep(delay) => {}
            }
            delay = FIND_EVERY;
            let (max, passes) = {
                let c = cfg.read().unwrap();
                (c.relay.max_relays, crate::relay::parse_passes(&c.relay.passes, &identity))
            };
            // Drop relays that went away or stopped accepting us.
            let mut changed = false;
            let mut kept = Vec::new();
            for (url, addr) in using.drain(..) {
                let ok = match pool.home_clients().into_iter().find(|c| c.url() == url) {
                    Some(c) => matches!(c.relay_usage().await, Ok(u) if u.authorized),
                    None => false,
                };
                if ok {
                    kept.push((url, addr));
                } else {
                    pool.remove(&url);
                    node.remove_advertised_address(&addr);
                    changed = true;
                }
            }
            using = kept;
            if using.len() < max {
                for ep in directory.find(64, Duration::from_secs(20)).await {
                    if using.len() >= max {
                        break;
                    }
                    let url = format!("ws://{ep}/v2/ws");
                    if using.iter().any(|(u, _)| *u == url) {
                        continue;
                    }
                    let Ok((key, limits)) = describe_relay(&url, Duration::from_secs(3)).await else { continue };
                    let worth_trying = key != identity.peer_id()
                        && match limits.relay_access {
                            RelayAccess::Open => true,
                            RelayAccess::Pass => passes.iter().any(|p| limits.pass_issuers.contains(&p.body.issuer)),
                            RelayAccess::Allowlist => true,
                        }
                        && limits.relay_bytes_per_sec > 0;
                    if !worth_trying {
                        continue;
                    }
                    let Ok(client) = pool.add_home(&url, Some(key)) else { continue };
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
                        tracing::info!(%url, relay = %key, "using relay from the directory");
                        using.push((url, addr));
                        changed = true;
                    } else {
                        pool.remove(&url);
                    }
                }
            }
            if changed {
                node.announce().await;
            }
            status.update(|s| s.using = using.iter().map(|(u, _)| u.clone()).collect());
        }
    });
}
