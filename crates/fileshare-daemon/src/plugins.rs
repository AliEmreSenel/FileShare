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

fn register_lan_discovery(cfg: &DaemonConfig, _identity: &Identity) -> Vec<Arc<dyn Discovery>> {
    if !cfg.discovery.lan {
        return Vec::new();
    }
    #[cfg(feature = "discovery-lan")]
    {
        // TODO(fileshare-discovery):
        // Expected constructor signature:
        //   let lan = fileshare_discovery::lan::LanDiscovery::new(identity.peer_id())?;
        //   return vec![Arc::new(lan)];
        tracing::warn!("feature `discovery-lan` enabled, awaiting fileshare-discovery::lan");
    }
    #[cfg(not(feature = "discovery-lan"))]
    {
        tracing::debug!(
            "discovery.lan=true in config, skipping because cargo feature `discovery-lan` is not enabled"
        );
    }
    Vec::new()
}

fn register_mainline_discovery(cfg: &DaemonConfig, _identity: &Identity) -> Vec<Arc<dyn Discovery>> {
    if !cfg.discovery.mainline {
        return Vec::new();
    }
    #[cfg(feature = "discovery-mainline")]
    {
        // TODO(fileshare-discovery):
        // Expected constructor signature:
        //   let ml = fileshare_discovery::mainline::MainlineDiscovery::new()?;
        //   return vec![Arc::new(ml)];
        tracing::warn!(
            "feature `discovery-mainline` enabled, awaiting fileshare-discovery::mainline"
        );
    }
    #[cfg(not(feature = "discovery-mainline"))]
    {
        tracing::warn!(
            "discovery.mainline=true in config, but daemon was built without cargo feature `discovery-mainline`"
        );
    }
    Vec::new()
}

fn register_kad_discovery(cfg: &DaemonConfig, _identity: &Identity) -> Vec<Arc<dyn Discovery>> {
    if !cfg.discovery.kad {
        return Vec::new();
    }
    #[cfg(feature = "discovery-kad")]
    {
        // TODO(fileshare-discovery):
        // Expected constructor signature:
        //   let kad = fileshare_discovery::kad::KadDiscovery::new(identity.clone())?;
        //   return vec![Arc::new(kad)];
        tracing::warn!("feature `discovery-kad` enabled, awaiting fileshare-discovery::kad");
    }
    #[cfg(not(feature = "discovery-kad"))]
    {
        tracing::warn!(
            "discovery.kad=true in config, but daemon was built without cargo feature `discovery-kad`"
        );
    }
    Vec::new()
}

fn register_nostr_discovery(cfg: &DaemonConfig, _identity: &Identity) -> Vec<Arc<dyn Discovery>> {
    if !cfg.discovery.nostr {
        return Vec::new();
    }
    #[cfg(feature = "discovery-nostr")]
    {
        // TODO(fileshare-discovery):
        // Expected constructor signature:
        //   let nostr = fileshare_discovery::nostr::NostrDiscovery::new(&cfg.discovery.nostr_relays)?;
        //   return vec![Arc::new(nostr)];
        tracing::warn!(
            relays = ?cfg.discovery.nostr_relays,
            "feature `discovery-nostr` enabled, awaiting fileshare-discovery::nostr"
        );
    }
    #[cfg(not(feature = "discovery-nostr"))]
    {
        tracing::warn!(
            "discovery.nostr=true in config, but daemon was built without cargo feature `discovery-nostr`"
        );
    }
    Vec::new()
}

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
