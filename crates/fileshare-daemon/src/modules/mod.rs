//! The modules built into FileShare. Each follows its own switch in the
//! configuration.

use crate::{config::DaemonConfig, module::Module};
use std::sync::Arc;

#[cfg(feature = "bluetooth")]
mod bluetooth;
mod changes;
mod discovery;
#[cfg(all(feature = "nat", feature = "rendezvous"))]
mod ice;
#[cfg(feature = "nat")]
mod quic;
#[cfg(feature = "rendezvous")]
pub mod relay;
#[cfg(feature = "rendezvous")]
mod rendezvous;
#[cfg(not(target_os = "wasi"))]
mod tcp;
#[cfg(feature = "webrtc")]
mod webrtc;

/// Reaching and finding other devices: each identity has its own. Some use what an earlier one shares.
pub fn connections() -> Vec<Arc<dyn Module>> {
    vec![
        #[cfg(not(target_os = "wasi"))]
        Arc::new(tcp::Tcp),
        #[cfg(feature = "nat")]
        Arc::new(quic::Quic),
        #[cfg(feature = "rendezvous")]
        Arc::new(rendezvous::Rendezvous),
        #[cfg(all(feature = "nat", feature = "rendezvous"))]
        Arc::new(ice::Ice),
        #[cfg(feature = "discovery-lan")]
        Arc::new(discovery::Lan),
        #[cfg(feature = "discovery-mainline")]
        Arc::new(discovery::Backend("mainline")),
        #[cfg(feature = "discovery-kad")]
        Arc::new(discovery::Backend("kad")),
        #[cfg(feature = "discovery-nostr")]
        Arc::new(discovery::Backend("nostr")),
        #[cfg(feature = "webrtc")]
        Arc::new(webrtc::WebRtc),
    ]
}

/// What there's one of per device.
pub fn services() -> Vec<Arc<dyn Module>> {
    vec![
        Arc::new(changes::Compression),
        Arc::new(changes::Dedup),
        Arc::new(crate::groups::AsModule),
        #[cfg(feature = "rendezvous")]
        Arc::new(relay::Relay),
        #[cfg(feature = "bluetooth")]
        Arc::new(bluetooth::Bluetooth),
    ]
}

/// Warn of what the configuration has on and this build doesn't have.
pub fn warn_of_missing(cfg: &DaemonConfig) {
    let rendezvous = cfg.discovery.rendezvous || cfg.transports.relay;
    for (on, built, setting) in [
        (
            cfg.transports.quic,
            cfg!(feature = "nat"),
            "transports.quic",
        ),
        (cfg.transports.ice, cfg!(feature = "nat"), "transports.ice"),
        (
            cfg.transports.webrtc,
            cfg!(feature = "webrtc"),
            "transports.webrtc",
        ),
        (
            rendezvous,
            cfg!(feature = "rendezvous"),
            "discovery.rendezvous",
        ),
        (
            cfg.discovery.lan,
            cfg!(feature = "discovery-lan"),
            "discovery.lan",
        ),
        (
            cfg.discovery.mainline,
            cfg!(feature = "discovery-mainline"),
            "discovery.mainline",
        ),
        (
            cfg.discovery.kad,
            cfg!(feature = "discovery-kad"),
            "discovery.kad",
        ),
        (
            cfg.discovery.nostr,
            cfg!(feature = "discovery-nostr"),
            "discovery.nostr",
        ),
    ] {
        if on && !built {
            tracing::warn!("{setting} is on, but this build doesn't have it");
        }
    }
}

#[cfg(all(test, feature = "rendezvous"))]
pub(crate) mod testing {
    use axum::{serve, Router};
    use fileshare_core::Identity;
    use fileshare_rendezvous::server::{axum_handler, Hub, HubConfig};
    use std::net::SocketAddr;
    use tokio::{net::TcpListener, task::JoinHandle};

    /// A server, without anything around it.
    pub fn hub(at: TcpListener, config: HubConfig) -> JoinHandle<()> {
        let hub = Hub::new(Identity::generate(), config);
        let app = Router::new().route("/v2/ws", axum_handler(hub));
        let app = app.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { serve(at, app).await.unwrap() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What an app shows of them as switches is in the configuration.
    #[test]
    fn switches_are_settings() {
        let all = serde_json::to_value(DaemonConfig::default()).unwrap();
        for module in connections().iter().chain(&services()) {
            let Some(key) = module.setting() else {
                continue;
            };
            let at = format!("/{}", key.replace('.', "/"));
            assert!(all.pointer(&at).unwrap().is_boolean(), "{key}");
        }
    }
}
