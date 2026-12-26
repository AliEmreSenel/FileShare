//! Serving as a peer relay: the daemon runs the same hub as the server, under its own
//! device key, on `relay.listen`. With `serve = "auto"` it asks the servers and
//! relays it's connected to to dial back (after trying a router port mapping)
//! and only advertises the relay once that works. If there are none, it's
//! enough that the router forwards the port. The default policy relays only
//! for peers holding a pass this device issued, at a modest bandwidth cap.

use super::{find::ServeStatus, norm_relay_key};
use crate::{
    config::{DaemonConfig, RelayServe},
    modules::discovery::LanHandle,
};
use fileshare_core::{id::PeerId, retry::Backoff, Identity};
use fileshare_rendezvous::{
    pool::RelayPool,
    proto::{Limits, RelayAccess},
    quic::{bind_quic_server, serve_quic, serve_tls_ws_listener, server_tls_config},
    server::{Hub, HubConfig, RelayPolicyConfig},
};
use futures::future::join_all;
use std::{collections::BTreeMap, net::SocketAddr, time::Duration};
use tokio::sync::watch;

/// How often it's announced, and how soon again if that failed: there may be no
/// network yet, or nobody who can tell whether others get here.
const REANNOUNCE: Duration = Duration::from_secs(20 * 60);
const RETRY: Duration = Duration::from_secs(30);
/// What connections to servers and port mappings take, about.
const SETTLE: Duration = Duration::from_secs(5);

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
        dir: Some(cfg.resolve_dirs().0),
        ..HubConfig::default()
    })
}

/// Whether that server is from the settings.
fn is_chosen(cfg: &DaemonConfig, url: &str) -> bool {
    let (servers, relays) = (&cfg.discovery.rendezvous_servers, &cfg.relay.use_relays);
    let mut all = servers.iter().chain(relays);
    all.any(|known| norm_relay_key(known) == norm_relay_key(url))
}

/// Where most of those who tried it reached this relay.
fn most_say(said: Vec<fileshare_core::Result<(String, PeerId)>>, me: PeerId) -> Option<String> {
    let mut times = BTreeMap::<String, usize>::new();
    for answer in said {
        match answer {
            Ok((url, key)) if key == me => *times.entry(url).or_default() += 1,
            Ok((url, key)) => tracing::warn!(%url, %key, "someone else answers there"),
            Err(e) => tracing::info!("nobody gets here from outside: {e}"),
        }
    }
    let most = times.into_iter().max_by_key(|(_, times)| *times);
    most.map(|(url, _)| url)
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

/// Start serving per `relay.serve`, and say how that goes in `status`.
pub async fn start(
    cfg: &DaemonConfig,
    identity: Identity,
    status: ServeStatus,
    shut: watch::Receiver<bool>,
) -> Option<Serving> {
    let mode = cfg.relay.serve;
    status.update(|s| {
        s.mode = format!("{mode:?}").to_lowercase();
        s.relay_id = identity.peer_id().to_string();
    });
    if mode == RelayServe::Off {
        return None;
    }
    let failed = |e: String| {
        tracing::warn!("not serving as a relay: {e}");
        status.update(|s| s.error = Some(e));
    };
    let hub_cfg = hub_config(cfg, &identity).map_err(failed).ok()?;
    let listen = cfg.relay.listen;
    let listener = tokio::net::TcpListener::bind(listen).await;
    let listener = listener.map_err(|e| format!("cannot listen on {listen}: {e}"));
    let listener = listener.map_err(failed).ok()?;
    let local = listener.local_addr().ok();
    let policy_groups = hub_cfg.relay.groups.clone();
    let policy_access = hub_cfg.relay.access;
    let hub = Hub::new(identity.clone(), hub_cfg);
    tokio::spawn(hub.clone().maintain());
    let mut sans = Vec::new();
    if let Some(addr) = local {
        sans.push(addr.ip().to_string());
    }
    if let Some(pub_url) = cfg.relay.public_url.as_deref() {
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
    let tls = server_tls_config(&identity, &sans, None);
    let tls = tls.map_err(|e| format!("cannot initialize peer relay TLS certificate: {e}"));
    let tls = tls.map_err(failed).ok()?;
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

    Some(Serving {
        cfg: cfg.clone(),
        identity,
        local,
        policy_groups,
        policy_access,
        status,
    })
}

/// A relay that runs, for others to find.
pub struct Serving {
    cfg: DaemonConfig,
    identity: Identity,
    local: Option<SocketAddr>,
    policy_groups: Vec<String>,
    policy_access: RelayAccess,
    status: ServeStatus,
}

impl Serving {
    /// Find out where others reach it, and say so, again and again.
    pub async fn advertise(
        self,
        mut networks: watch::Receiver<u64>,
        pool: Option<RelayPool>,
        lan: Option<LanHandle>,
        mut shut: watch::Receiver<bool>,
    ) {
        let Self {
            cfg,
            identity,
            local,
            policy_groups,
            policy_access,
            status,
        } = self;
        let port = local.map(|a| a.port()).unwrap_or(0);
        #[cfg(not(feature = "discovery-lan"))]
        let _ = &lan;
        let _ = (&policy_groups, policy_access);
        #[cfg(feature = "nat")]
        let mapping =
            fileshare_nat::port_mapping::RouterMapping::start_tcp(port, "FileShare relay").ok();
        #[cfg(feature = "discovery-mainline")]
        let directory = (cfg.relay.advertise).then(|| super::find::directory(&cfg));
        let mut delay = SETTLE;
        let mut retries = Backoff::new(RETRY, REANNOUNCE);
        loop {
            tokio::select! {
                _ = shut.changed() => return,
                _ = tokio::time::sleep(delay) => {}
                // Others find it somewhere else now, maybe, once it's connected
                // again.
                Ok(()) = networks.changed() => {
                    retries.reset();
                    delay = SETTLE;
                    continue;
                }
            }
            // The router may have given another port to it.
            #[cfg(feature = "nat")]
            let forwarded = mapping.as_ref().and_then(|m| m.public_address());
            #[cfg(not(feature = "nat"))]
            let forwarded: Option<SocketAddr> = None;
            let port = forwarded.map_or(port, |a| a.port());

            // Any server or relay we're connected to can try whether it gets here.
            let mut reachable = None;
            let mut public_url = cfg.relay.public_url.clone();
            let others = pool.as_ref().map(|p| p.home_clients()).unwrap_or_default();
            // Found ones could say anything, so those from the settings first.
            let (chosen, found): (Vec<_>, Vec<_>) =
                others.iter().partition(|c| is_chosen(&cfg, c.url()));
            for some in [chosen, found] {
                let said = join_all(some.into_iter().map(|c| c.probe(port))).await;
                if said.is_empty() || reachable == Some(true) {
                    continue;
                }
                let at = most_say(said, identity.peer_id());
                reachable = Some(at.is_some());
                public_url = public_url.or(at);
            }
            // Without any, the router's word has to do.
            if let (None, Some(at)) = (reachable, forwarded) {
                reachable = Some(true);
                public_url.get_or_insert(format!("wss://{at}/v2/ws"));
            }
            let advertise = cfg.relay.serve == RelayServe::On || reachable == Some(true);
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
                        let now = fileshare_core::store::now_secs();
                        let ann = fileshare_discovery::RelayAnnouncement {
                            peer: identity.peer_id(),
                            urls,
                            groups: policy_groups.clone(),
                            access: super::find::access_label(policy_access).to_string(),
                            ts: now,
                            expires_at: now + fileshare_discovery::RELAY_ANNOUNCE_TTL_SECS,
                        };
                        if let Ok(signed) = ann.sign(&identity) {
                            #[cfg(feature = "discovery-nostr")]
                            {
                                let nostr = crate::modules::discovery::nostr_relays(&cfg);
                                advertised |= !nostr.is_empty()
                                    && fileshare_discovery::nostr::publish_relay_announcement(
                                        &nostr, &identity, &signed,
                                    )
                                    .await
                                    .is_ok();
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
            delay = match advertised || !cfg.relay.advertise {
                true => {
                    retries.reset();
                    REANNOUNCE
                }
                false => retries.next_delay(),
            };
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelayServe;
    use fileshare_core::Error;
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

    /// One that lies doesn't say where this device is, if there are others.
    #[test]
    fn most_decide() {
        let (me, other) = (
            Identity::generate().peer_id(),
            Identity::generate().peer_id(),
        );
        let here = |url: &str| Ok((url.to_string(), me));
        let said = vec![here("a"), here("b"), Err(Error::Timeout), here("b")];
        assert_eq!(most_say(said, me).as_deref(), Some("b"));
        let said = vec![Ok(("a".into(), other)), Err(Error::Closed)];
        assert_eq!(most_say(said, me), None);

        let mut cfg = DaemonConfig::default();
        cfg.discovery.rendezvous_servers = vec!["wss://mine.example/v2/ws".into()];
        cfg.relay.use_relays = vec![format!("quic://friend.example:7#{other}")];
        let chosen = |url| is_chosen(&cfg, url);
        assert!(chosen("wss://mine.example/v2/ws") && chosen("quic://friend.example:7"));
        assert!(!chosen("wss://found.example/v2/ws"));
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

        let (shut_tx, shut_rx) = watch::channel(false);
        let status = ServeStatus::default();
        let (id, st) = (relay_id.clone(), status.clone());
        assert!(start(&cfg, id, st, shut_rx).await.is_some());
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
