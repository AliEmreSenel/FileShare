//! The modules built into FileShare. Each follows its own switch in the
//! configuration.

use crate::{config::DaemonConfig, module::Module};

#[cfg(feature = "bluetooth")]
mod bluetooth;
mod discovery;
#[cfg(all(feature = "nat", feature = "rendezvous"))]
mod ice;
#[cfg(feature = "rendezvous")]
mod mailbox;
#[cfg(feature = "nat")]
mod quic;
#[cfg(feature = "rendezvous")]
pub mod relay;
#[cfg(feature = "rendezvous")]
mod rendezvous;
mod tcp;
#[cfg(feature = "webrtc")]
mod webrtc;

/// Reaching and finding other devices, for every identity. Some use what an
/// earlier one shares.
pub const CONNECTIONS: &[&dyn Module] = &[
    &tcp::Tcp,
    #[cfg(feature = "nat")]
    &quic::Quic,
    #[cfg(feature = "rendezvous")]
    &rendezvous::Rendezvous,
    #[cfg(all(feature = "nat", feature = "rendezvous"))]
    &ice::Ice,
    #[cfg(feature = "discovery-lan")]
    &discovery::Lan,
    #[cfg(feature = "discovery-mainline")]
    &discovery::Backend("mainline"),
    #[cfg(feature = "discovery-kad")]
    &discovery::Backend("kad"),
    #[cfg(feature = "discovery-nostr")]
    &discovery::Backend("nostr"),
    #[cfg(feature = "webrtc")]
    &webrtc::WebRtc,
];

/// What there's one of per device.
pub const SERVICES: &[&dyn Module] = &[
    #[cfg(feature = "rendezvous")]
    &mailbox::Mailbox,
    #[cfg(feature = "rendezvous")]
    &relay::Relay,
    #[cfg(feature = "bluetooth")]
    &bluetooth::Bluetooth,
];

/// Warn of what the configuration has on and this build doesn't have.
pub fn warn_of_missing(cfg: &DaemonConfig) {
    let rendezvous = cfg.discovery.rendezvous || cfg.transports.relay || cfg.mailbox.enabled;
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
