//! Transport & discovery plugin registration hooks.
//!
//! Only `fileshare-core`'s built-in `TcpTransport` (and Noise suites + `FsStore`
//! inside `NodeBuilder`) are wired unconditionally today. Sibling crates
//! (`fileshare-rendezvous`, `fileshare-nat`, `fileshare-discovery`,
//! `fileshare-webrtc`, `fileshare-blip`) are wired behind cargo features via the
//! registration hooks below as they land.

use crate::config::DaemonConfig;
use fileshare_core::{
    discovery::{Discovery, DiscoverySet},
    engine::NodeBuilder,
    transport::{tcp::TcpTransport, Address, Transport},
    Identity, Result,
};
use std::{net::SocketAddr, sync::Arc};

/// Collected plugin outputs wired into [`NodeBuilder`] and [`fileshare_ipc::EmbeddedBackend`].
pub struct PluginBundle {
    pub discovery: DiscoverySet,
}

/// Register all enabled transports, discovery backends, and advertised addresses.
pub fn register_plugins(
    mut builder: NodeBuilder,
    cfg: &DaemonConfig,
    identity: &Identity,
) -> Result<(NodeBuilder, PluginBundle)> {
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
    builder = register_nat_quic(builder, cfg, identity);
    let (b, d) = register_rendezvous(builder, cfg, identity);
    builder = b;
    for item in d {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }

    for item in register_lan_discovery(cfg, identity) {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }
    for item in register_mainline_discovery(cfg, identity) {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }
    for item in register_kad_discovery(cfg, identity) {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }
    for item in register_nostr_discovery(cfg, identity) {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }

    builder = register_webrtc(builder, cfg, identity);
    let (b, d) = register_blip(builder, cfg, identity);
    builder = b;
    for item in d {
        builder = builder.discovery(item.clone());
        discovery.add(item);
    }

    Ok((builder, PluginBundle { discovery }))
}

fn register_nat_quic(builder: NodeBuilder, cfg: &DaemonConfig, _identity: &Identity) -> NodeBuilder {
    if !cfg.transports.quic {
        return builder;
    }
    #[cfg(feature = "nat")]
    {
        // TODO(fileshare-nat):
        // Expected constructor signature:
        //   let bind: SocketAddr = cfg.transports.quic_bind.parse()?;
        //   let quic = fileshare_nat::QuicTransport::bind(bind, identity.clone(), stun_servers)?;
        //   builder = builder.transport(Arc::new(quic));
        tracing::warn!(
            bind = %cfg.transports.quic_bind,
            "feature `nat` enabled, awaiting fileshare-nat implementation"
        );
    }
    #[cfg(not(feature = "nat"))]
    {
        tracing::warn!(
            "transports.quic=true in config, but daemon was built without cargo feature `nat`"
        );
    }
    builder
}

#[allow(unused_variables, unreachable_code)]
fn register_rendezvous(
    builder: NodeBuilder,
    cfg: &DaemonConfig,
    identity: &Identity,
) -> (NodeBuilder, Vec<Arc<dyn Discovery>>) {
    let discoveries: Vec<Arc<dyn Discovery>> = Vec::new();
    if !cfg.discovery.rendezvous && !cfg.transports.relay {
        return (builder, discoveries);
    }
    #[cfg(feature = "rendezvous")]
    {
        let mut builder = builder;
        let mut discoveries = discoveries;
        for url in &cfg.discovery.rendezvous_servers {
            let ccfg = fileshare_rendezvous::client::ClientConfig::new(url.as_str());
            match fileshare_rendezvous::client::RendezvousClient::start(ccfg, identity.clone()) {
                Ok(client) => {
                    if cfg.discovery.rendezvous {
                        discoveries.push(Arc::new(client.clone()) as Arc<dyn Discovery>);
                    }
                    if cfg.transports.relay {
                        builder = builder.advertise(client.relay_address());
                        builder = builder.transport(Arc::new(client) as Arc<dyn Transport>);
                    }
                    tracing::info!(%url, "registered rendezvous server");
                }
                Err(e) => tracing::warn!(%url, "invalid rendezvous server: {e}"),
            }
        }
        return (builder, discoveries);
    }
    #[cfg(not(feature = "rendezvous"))]
    {
        tracing::warn!(
            "rendezvous/relay enabled in config, but daemon was built without cargo feature `rendezvous`"
        );
    }
    (builder, discoveries)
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
fn build_one(
    cfg: &DaemonConfig,
    identity: &Identity,
    keep: &str,
) -> Vec<Arc<dyn Discovery>> {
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
                tracing::warn!(
                    concat!("discovery.", $key, "=true in config, but the daemon was built without cargo feature `", $feature, "`")
                );
                Vec::new()
            }
        }
    };
}

discovery_hook!(register_lan_discovery, lan, "discovery-lan", "lan");
discovery_hook!(register_mainline_discovery, mainline, "discovery-mainline", "mainline");
discovery_hook!(register_kad_discovery, kad, "discovery-kad", "kad");
discovery_hook!(register_nostr_discovery, nostr, "discovery-nostr", "nostr");

fn register_webrtc(builder: NodeBuilder, cfg: &DaemonConfig, _identity: &Identity) -> NodeBuilder {
    if !cfg.transports.webrtc {
        return builder;
    }
    #[cfg(feature = "webrtc")]
    {
        // TODO(fileshare-webrtc):
        // Expected constructor signature:
        //   let rtc = fileshare_webrtc::WebRtcTransport::new(identity.clone(), signal_channel)?;
        //   builder = builder.transport(Arc::new(rtc));
        tracing::warn!("feature `webrtc` enabled, awaiting fileshare-webrtc implementation");
    }
    #[cfg(not(feature = "webrtc"))]
    {
        tracing::warn!(
            "transports.webrtc=true in config, but daemon was built without cargo feature `webrtc`"
        );
    }
    builder
}

fn register_blip(
    builder: NodeBuilder,
    cfg: &DaemonConfig,
    _identity: &Identity,
) -> (NodeBuilder, Vec<Arc<dyn Discovery>>) {
    let discoveries = Vec::new();
    if !cfg.transports.blip
        && !cfg.discovery.blip
        && cfg.discovery.blip_level == crate::config::BlipLevel::Off
    {
        return (builder, discoveries);
    }
    #[cfg(feature = "blip")]
    {
        // TODO(fileshare-blip):
        // Expected constructor signature:
        //   let blip = fileshare_blip::BlipBackend::new(identity.clone(), cfg.discovery.blip_level)?;
        //   if cfg.discovery.blip {
        //       discoveries.push(blip.discovery() as Arc<dyn Discovery>);
        //   }
        //   if cfg.transports.blip {
        //       builder = builder.transport(blip.transport() as Arc<dyn Transport>);
        //   }
        tracing::warn!("feature `blip` enabled, awaiting fileshare-blip implementation");
    }
    #[cfg(not(feature = "blip"))]
    {
        tracing::warn!(
            "blip enabled in config, but daemon was built without cargo feature `blip`"
        );
    }
    (builder, discoveries)
}
