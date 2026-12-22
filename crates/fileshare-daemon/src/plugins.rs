//! Transport & discovery plugin registration hooks.
//!
//! Only `fileshare-core`'s built-in `TcpTransport` (and Noise suites + `FsStore`
//! inside `NodeBuilder`) are wired unconditionally today. Sibling crates
//! (`fileshare-rendezvous`, `fileshare-nat`, `fileshare-discovery`,
//! `fileshare-webrtc`) are wired behind cargo features via the
//! registration hooks below as they land.

use crate::config::DaemonConfig;
use fileshare_core::{
    discovery::{Discovery, DiscoverySet},
    engine::NodeBuilder,
    transport::{tcp::TcpTransport, Address, Transport},
    Identity, Result,
};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
};

/// Collected plugin outputs wired into [`NodeBuilder`] and [`fileshare_ipc::EmbeddedBackend`].
pub struct PluginBundle {
    pub discovery: DiscoverySet,
    /// Connected rendezvous servers (mailbox, signalling).
    pub rendezvous: Vec<RendezvousHandle>,
    /// The relay transport (rendezvous servers and peer relays).
    pub relay_pool: Option<RelayPoolHandle>,
    /// Concrete LAN discovery handle (used for peer relay announcements/discovery).
    pub lan: Option<LanHandle>,
}

#[cfg(feature = "rendezvous")]
pub type RendezvousHandle = fileshare_rendezvous::client::RendezvousClient;
#[cfg(not(feature = "rendezvous"))]
pub type RendezvousHandle = ();
#[cfg(feature = "rendezvous")]
pub type RelayPoolHandle = fileshare_rendezvous::pool::RelayPool;
#[cfg(not(feature = "rendezvous"))]
pub type RelayPoolHandle = ();
#[cfg(feature = "discovery-lan")]
pub type LanHandle = Arc<fileshare_discovery::LanDiscovery>;
#[cfg(not(feature = "discovery-lan"))]
pub type LanHandle = ();

/// Register all enabled transports, discovery backends, and advertised addresses.
pub fn register_plugins(
    builder: NodeBuilder,
    cfg: &DaemonConfig,
    identity: &Identity,
) -> Result<(NodeBuilder, PluginBundle)> {
    register_plugins_with_config(builder, Arc::new(RwLock::new(cfg.clone())), None, identity)
}

/// Same as [`register_plugins`], sharing the live daemon config handle so runtime
/// IPC updates persist cleanly.
pub fn register_plugins_with_config(
    mut builder: NodeBuilder,
    cfg_shared: Arc<RwLock<DaemonConfig>>,
    cfg_path: Option<PathBuf>,
    identity: &Identity,
) -> Result<(NodeBuilder, PluginBundle)> {
    let cfg = cfg_shared.read().unwrap().clone();
    let mut discovery = DiscoverySet::default();

    // ---- Built-in core transports ------------------------------------------
    if cfg.transports.tcp {
        let bind: SocketAddr = cfg.transports.tcp_bind.parse().map_err(|e| {
            fileshare_core::Error::malformed(format!(
                "invalid transports.tcp_bind {:?}: {e}",
                cfg.transports.tcp_bind
            ))
        })?;
        let tcp: Arc<dyn Transport> = Arc::new(TcpTransport { bind });
        builder = builder.transport(tcp);
        tracing::info!(%bind, "registered transport: tcp");
    }

    for raw in &cfg.node.advertise_addresses {
        match Address::new(raw.clone()) {
            Ok(addr) => builder = builder.advertise(addr),
            Err(e) => tracing::warn!(address = %raw, "ignoring invalid advertise address: {e}"),
        }
    }

    // ---- Feature-gated plugin hooks ----------------------------------------
    let (b, quic) = register_nat_quic(builder, &cfg, identity);
    builder = b;
    let (b, d, rendezvous, relay_pool) =
        register_rendezvous(builder, &cfg, identity, quic.as_ref());
    builder = b;
    for item in d {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }

    let (lan, lan_items) = register_lan_discovery(&cfg, identity);
    for item in lan_items {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }
    for item in register_mainline_discovery(&cfg, identity) {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }
    for item in register_kad_discovery(&cfg, identity) {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }
    for item in register_nostr_discovery(&cfg, identity) {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }

    builder = register_webrtc(builder, &cfg, identity);
    let _ = (cfg_shared, cfg_path);

    Ok((
        builder,
        PluginBundle {
            discovery,
            rendezvous,
            relay_pool,
            lan,
        },
    ))
}

/// Bind the QUIC transport (also the shared UDP socket used by ICE).
fn register_nat_quic(
    builder: NodeBuilder,
    cfg: &DaemonConfig,
    _identity: &Identity,
) -> (NodeBuilder, Option<QuicHandle>) {
    if !cfg.transports.quic {
        return (builder, None);
    }
    #[cfg(feature = "nat")]
    {
        let bind: std::net::SocketAddr = match cfg.transports.quic_bind.parse() {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(bind = %cfg.transports.quic_bind, "invalid transports.quic_bind: {e}");
                return (builder, None);
            }
        };
        match fileshare_nat::QuicTransport::bind(bind) {
            Ok(quic) => {
                tracing::info!(%bind, "registered transport: quic");
                let builder = builder.transport(Arc::new(quic.clone()) as Arc<dyn Transport>);
                (builder, Some(quic))
            }
            Err(e) => {
                tracing::warn!(%bind, "failed to bind QUIC transport: {e}");
                (builder, None)
            }
        }
    }
    #[cfg(not(feature = "nat"))]
    {
        tracing::warn!(
            "transports.quic=true in config, but daemon was built without cargo feature `nat`"
        );
        (builder, None)
    }
}

#[cfg(feature = "nat")]
type QuicHandle = fileshare_nat::QuicTransport;
#[cfg(not(feature = "nat"))]
type QuicHandle = ();

/// Bridges rendezvous signalling to the ICE transport.
#[cfg(all(feature = "nat", feature = "rendezvous"))]
struct RendezvousSignaling(fileshare_rendezvous::client::RendezvousClient);

#[cfg(all(feature = "nat", feature = "rendezvous"))]
#[async_trait::async_trait]
impl fileshare_nat::Signaling for RendezvousSignaling {
    async fn send(
        &self,
        to: fileshare_core::PeerId,
        msg: serde_json::Value,
    ) -> fileshare_core::Result<()> {
        self.0.send_signal(to, msg).await
    }
    fn incoming(&self) -> fileshare_nat::ice::Signals {
        let stream = self.0.signals();
        Box::pin(futures::stream::unfold(stream, |mut s| async move {
            s.recv().await.map(|item| (item, s))
        }))
    }
}

#[cfg(all(feature = "nat", feature = "rendezvous"))]
fn ice_config(cfg: &DaemonConfig) -> fileshare_nat::IceConfig {
    use std::net::ToSocketAddrs;
    let resolve = |s: &str| -> Option<std::net::SocketAddr> {
        match s.to_socket_addrs() {
            Ok(mut it) => it.next(),
            Err(e) => {
                tracing::warn!(server = %s, "cannot resolve NAT server: {e}");
                None
            }
        }
    };
    fileshare_nat::IceConfig {
        stun_servers: cfg
            .transports
            .stun_servers
            .iter()
            .filter_map(|s| resolve(s))
            .collect(),
        turn_servers: cfg
            .transports
            .turn_servers
            .iter()
            .filter_map(|t| {
                resolve(&t.server).map(|a| {
                    fileshare_nat::turn::TurnEndpoint::new(
                        a,
                        t.username.clone(),
                        t.password.clone(),
                    )
                })
            })
            .collect(),
        allow_port_spray: cfg.transports.allow_port_spray,
        ..Default::default()
    }
}

/// Short-lived TURN logins issued by a rendezvous server.
#[cfg(all(feature = "nat", feature = "rendezvous"))]
struct RendezvousTurn(fileshare_rendezvous::client::RendezvousClient);

#[cfg(all(feature = "nat", feature = "rendezvous"))]
#[async_trait::async_trait]
impl fileshare_nat::TurnSource for RendezvousTurn {
    async fn endpoints(&self) -> Vec<fileshare_nat::turn::TurnEndpoint> {
        let creds = self.0.turn_credentials().await.unwrap_or_default();
        let mut out = Vec::new();
        for c in creds {
            for url in &c.urls {
                let Some(authority) = turn_udp_authority(url) else {
                    continue;
                };
                if let Ok(Some(addr)) = tokio::net::lookup_host(authority)
                    .await
                    .map(|mut a| a.next())
                {
                    out.push(fileshare_nat::turn::TurnEndpoint::new(
                        addr,
                        c.username.clone(),
                        c.password.clone(),
                    ));
                }
            }
        }
        out
    }
}

/// `turn:host[:port][?transport=udp]` -> `host:port`. Native ICE speaks
/// TURN over UDP only, so `turns:` and `transport=tcp` are skipped.
#[cfg(any(test, all(feature = "nat", feature = "rendezvous")))]
fn turn_udp_authority(url: &str) -> Option<String> {
    let rest = url.strip_prefix("turn:")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let (host, query) = rest.split_once('?').unwrap_or((rest, ""));
    if query
        .split('&')
        .any(|kv| kv.eq_ignore_ascii_case("transport=tcp"))
        || host.is_empty()
        || host.contains('@')
    {
        return None;
    }
    let has_port = match host.rsplit_once(':') {
        Some((h, p)) => {
            !(h.starts_with('[') && !h.ends_with(']'))
                && !p.contains(']')
                && p.parse::<u16>().is_ok()
        }
        None => false,
    };
    Some(if has_port {
        host.to_string()
    } else {
        format!("{host}:3478")
    })
}

/// `ws://host:port/v2/ws` -> `host:port`.
#[cfg(all(feature = "nat", feature = "rendezvous"))]
fn url_authority(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

#[allow(unused_variables, unreachable_code)]
fn register_rendezvous(
    builder: NodeBuilder,
    cfg: &DaemonConfig,
    identity: &Identity,
    quic: Option<&QuicHandle>,
) -> (
    NodeBuilder,
    Vec<Arc<dyn Discovery>>,
    Vec<RendezvousHandle>,
    Option<RelayPoolHandle>,
) {
    let _ = quic;
    #[allow(unused_mut)]
    let mut clients: Vec<RendezvousHandle> = Vec::new();
    let discoveries: Vec<Arc<dyn Discovery>> = Vec::new();
    let peer_relays = !cfg.relay.use_relays.is_empty() || cfg.relay.find_relays;
    if !cfg.discovery.rendezvous
        && !cfg.transports.relay
        && !cfg.mailbox.enabled
        && !cfg.transports.ice
        && !peer_relays
    {
        return (builder, discoveries, clients, None);
    }
    #[cfg(feature = "rendezvous")]
    {
        let mut builder = builder;
        let mut discoveries = discoveries;
        let mut template = fileshare_rendezvous::client::ClientConfig::new("");
        template.passes = crate::relay::parse_passes(&cfg.relay.passes, identity);
        let pool = fileshare_rendezvous::pool::RelayPool::new(identity.clone(), template);
        for url in &cfg.discovery.rendezvous_servers {
            let added = if cfg.transports.relay {
                pool.add_home(url, None)
            } else {
                pool.add_quiet(url, None)
            };
            match added {
                Ok(client) => {
                    if cfg.discovery.rendezvous {
                        discoveries.push(Arc::new(client.clone()) as Arc<dyn Discovery>);
                    }
                    #[cfg(feature = "nat")]
                    if cfg.transports.ice {
                        if let Some(quic) = quic {
                            let sig = Arc::new(RendezvousSignaling(client.clone()));
                            let mut ice_cfg = ice_config(cfg);
                            ice_cfg.turn_source = Some(Arc::new(RendezvousTurn(client.clone())));
                            match fileshare_nat::IceTransport::new(
                                quic.clone(),
                                identity.peer_id(),
                                url_authority(url),
                                sig,
                                ice_cfg,
                            ) {
                                Ok(ice) => {
                                    builder =
                                        builder.transport(Arc::new(ice) as Arc<dyn Transport>);
                                    tracing::info!(%url, "registered transport: ice");
                                }
                                Err(e) => {
                                    tracing::warn!(%url, "failed to start ICE transport: {e}")
                                }
                            }
                        } else {
                            tracing::warn!("transports.ice=true needs transports.quic=true");
                        }
                    }
                    clients.push(client.clone());
                    if cfg.transports.relay {
                        builder = builder.advertise(pool.address_via(&client));
                    }
                    tracing::info!(%url, "registered rendezvous server");
                }
                Err(e) => tracing::warn!(%url, "invalid rendezvous server: {e}"),
            }
        }
        // Peer relays we stay reachable through: "ws://host:port[/v2/ws]#<relay id>".
        for spec in &cfg.relay.use_relays {
            match crate::relay::parse_relay_spec(spec) {
                Ok((url, pin)) => match pool.add_home(&url, pin) {
                    Ok(client) => {
                        builder = builder.advertise(pool.address_via(&client));
                        tracing::info!(%url, pinned = pin.is_some(), "using peer relay");
                    }
                    Err(e) => tracing::warn!(%url, "invalid peer relay: {e}"),
                },
                Err(e) => tracing::warn!(spec, "invalid relay.use_relays entry: {e}"),
            }
        }
        if cfg.transports.relay || peer_relays {
            builder = builder.transport(Arc::new(pool.clone()) as Arc<dyn Transport>);
            tracing::info!("registered transport: relay pool");
        }
        for url in &cfg.relay.starred_relays {
            if let Err(e) = pool.set_starred(url, true) {
                tracing::warn!(url, "ignoring invalid starred relay entry: {e}");
            }
        }
        return (builder, discoveries, clients, Some(pool));
    }
    #[cfg(not(feature = "rendezvous"))]
    {
        tracing::warn!(
            "rendezvous/relay enabled in config, but daemon was built without cargo feature `rendezvous`"
        );
    }
    (builder, discoveries, clients, None)
}

/// Backend tuning for the decentralised discovery crate: `[discovery.backends.*]`
/// tables in the daemon config, with the simple `discovery.<name>` booleans
/// (and `discovery.nostr_relays`) taking precedence.
#[cfg(any(
    feature = "discovery-lan",
    feature = "discovery-mainline",
    feature = "discovery-kad",
    feature = "discovery-nostr"
))]
fn discovery_backend_config(cfg: &DaemonConfig) -> fileshare_discovery::DiscoveryConfig {
    let mut dc: fileshare_discovery::DiscoveryConfig =
        match toml::Value::Table(cfg.discovery.backends.clone()).try_into() {
            Ok(dc) => dc,
            Err(e) => {
                tracing::warn!("invalid [discovery.backends] config, using defaults: {e}");
                fileshare_discovery::DiscoveryConfig::default()
            }
        };
    dc.lan.enabled = cfg.discovery.lan;
    dc.mainline.enabled = cfg.discovery.mainline;
    dc.kad.enabled = cfg.discovery.kad;
    dc.nostr.enabled = cfg.discovery.nostr;
    if !cfg.discovery.nostr_relays.is_empty() {
        dc.nostr.relays = cfg.discovery.nostr_relays.clone();
    }
    dc
}

/// Build exactly one backend from the discovery crate (others disabled).
#[cfg(any(
    feature = "discovery-lan",
    feature = "discovery-mainline",
    feature = "discovery-kad",
    feature = "discovery-nostr"
))]
fn build_one(cfg: &DaemonConfig, identity: &Identity, keep: &str) -> Vec<Arc<dyn Discovery>> {
    let mut dc = discovery_backend_config(cfg);
    dc.lan.enabled &= keep == "lan";
    dc.mainline.enabled &= keep == "mainline";
    dc.kad.enabled &= keep == "kad";
    dc.nostr.enabled &= keep == "nostr";
    let out = fileshare_discovery::build(&dc, identity);
    for d in &out {
        tracing::info!(backend = d.name(), "registered discovery");
    }
    out
}

macro_rules! discovery_hook {
    ($fn_name:ident, $field:ident, $feature:literal, $key:literal) => {
        fn $fn_name(cfg: &DaemonConfig, identity: &Identity) -> Vec<Arc<dyn Discovery>> {
            let _ = identity;
            if !cfg.discovery.$field {
                return Vec::new();
            }
            #[cfg(feature = $feature)]
            {
                return build_one(cfg, identity, $key);
            }
            #[cfg(not(feature = $feature))]
            {
                tracing::warn!(concat!(
                    "discovery.",
                    $key,
                    "=true in config, but the daemon was built without cargo feature `",
                    $feature,
                    "`"
                ));
                Vec::new()
            }
        }
    };
}

fn register_lan_discovery(
    cfg: &DaemonConfig,
    identity: &Identity,
) -> (Option<LanHandle>, Vec<Arc<dyn Discovery>>) {
    let _ = identity;
    if !cfg.discovery.lan {
        return (None, Vec::new());
    }
    #[cfg(feature = "discovery-lan")]
    {
        let dc = discovery_backend_config(cfg);
        match fileshare_discovery::LanDiscovery::new(dc.lan, identity) {
            Ok(lan) => {
                let handle = Arc::new(lan);
                let disc: Arc<dyn Discovery> = handle.clone();
                tracing::info!(backend = disc.name(), "registered discovery");
                (Some(handle), vec![disc])
            }
            Err(e) => {
                tracing::warn!("failed to start lan discovery: {e}");
                (None, Vec::new())
            }
        }
    }
    #[cfg(not(feature = "discovery-lan"))]
    {
        tracing::warn!(
            "discovery.lan=true in config, but the daemon was built without cargo feature `discovery-lan`"
        );
        (None, Vec::new())
    }
}

discovery_hook!(
    register_mainline_discovery,
    mainline,
    "discovery-mainline",
    "mainline"
);
discovery_hook!(register_kad_discovery, kad, "discovery-kad", "kad");
discovery_hook!(register_nostr_discovery, nostr, "discovery-nostr", "nostr");

fn register_webrtc(builder: NodeBuilder, cfg: &DaemonConfig, _identity: &Identity) -> NodeBuilder {
    if !cfg.transports.webrtc {
        return builder;
    }
    #[cfg(feature = "webrtc")]
    {
        let config = fileshare_webrtc::Config {
            stun_servers: cfg.transports.stun_servers.clone(),
            turn_servers: cfg
                .transports
                .turn_servers
                .iter()
                .map(|server| fileshare_webrtc::TurnServer {
                    server: server.server.clone(),
                    username: server.username.clone(),
                    password: server.password.clone(),
                })
                .collect(),
            ..Default::default()
        };
        match fileshare_webrtc::WebRtcTransport::start(
            &cfg.discovery.rendezvous_servers,
            _identity,
            config,
        ) {
            Ok(transport) => {
                tracing::info!("registered transport: webrtc");
                return builder.transport(Arc::new(transport));
            }
            Err(err) => tracing::warn!(%err, "failed to register WebRTC transport"),
        }
    }
    #[cfg(not(feature = "webrtc"))]
    {
        tracing::warn!(
            "transports.webrtc=true in config, but daemon was built without cargo feature `webrtc`"
        );
    }
    builder
}

#[cfg(test)]
mod tests {
    use super::turn_udp_authority;

    #[test]
    fn turn_urls_to_udp_authorities() {
        assert_eq!(
            turn_udp_authority("turn:fs.example:3479").as_deref(),
            Some("fs.example:3479")
        );
        assert_eq!(
            turn_udp_authority("turn:fs.example").as_deref(),
            Some("fs.example:3478")
        );
        assert_eq!(
            turn_udp_authority("turn:fs.example:3478?transport=udp").as_deref(),
            Some("fs.example:3478")
        );
        assert_eq!(
            turn_udp_authority("turn:[2001:db8::1]:3479").as_deref(),
            Some("[2001:db8::1]:3479")
        );
        assert_eq!(
            turn_udp_authority("turn:[2001:db8::1]").as_deref(),
            Some("[2001:db8::1]:3478")
        );
        assert_eq!(turn_udp_authority("turn:fs.example?transport=tcp"), None);
        assert_eq!(turn_udp_authority("turns:fs.example:5349"), None);
        assert_eq!(turn_udp_authority("stun:fs.example"), None);
    }
}
