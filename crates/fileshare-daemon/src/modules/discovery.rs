//! Finding devices without a server: on the local network, in the BitTorrent
//! and Kademlia DHTs, and through Nostr relays (crate `fileshare-discovery`).

#[cfg(feature = "discovery-lan")]
pub type LanHandle = std::sync::Arc<fileshare_discovery::LanDiscovery>;
#[cfg(all(feature = "rendezvous", not(feature = "discovery-lan")))]
pub type LanHandle = ();

#[cfg(any(
    feature = "discovery-lan",
    feature = "discovery-mainline",
    feature = "discovery-kad",
    feature = "discovery-nostr"
))]
pub use built::*;

#[cfg(any(
    feature = "discovery-lan",
    feature = "discovery-mainline",
    feature = "discovery-kad",
    feature = "discovery-nostr"
))]
mod built {
    use crate::{
        config::DaemonConfig,
        module::{Module, Setup},
    };
    use async_trait::async_trait;
    use fileshare_core::Result;
    use fileshare_discovery::DiscoveryConfig;

    /// The local network (`discovery.lan`). Shares its [`super::LanHandle`],
    /// which peer relays announce themselves on.
    #[cfg(feature = "discovery-lan")]
    pub struct Lan;

    #[cfg(feature = "discovery-lan")]
    #[async_trait]
    impl Module for Lan {
        async fn register(&self, setup: &mut Setup) -> Result<()> {
            let cfg = setup.config();
            if !cfg.discovery.lan {
                return Ok(());
            }
            let tuning = discovery_backend_config(&cfg).lan;
            match fileshare_discovery::LanDiscovery::new(tuning, &setup.identity) {
                Ok(lan) => {
                    let lan = std::sync::Arc::new(lan);
                    setup.discovery(lan.clone());
                    setup.share::<super::LanHandle>(lan);
                }
                Err(e) => tracing::warn!("failed to start lan discovery: {e}"),
            }
            Ok(())
        }
    }

    /// `mainline`, `kad` or `nostr`, each on with `discovery.<name>`.
    #[cfg(any(
        feature = "discovery-mainline",
        feature = "discovery-kad",
        feature = "discovery-nostr"
    ))]
    pub struct Backend(pub &'static str);

    #[cfg(any(
        feature = "discovery-mainline",
        feature = "discovery-kad",
        feature = "discovery-nostr"
    ))]
    #[async_trait]
    impl Module for Backend {
        async fn register(&self, setup: &mut Setup) -> Result<()> {
            let mut dc = discovery_backend_config(&setup.config());
            dc.lan.enabled = false;
            dc.mainline.enabled &= self.0 == "mainline";
            dc.kad.enabled &= self.0 == "kad";
            dc.nostr.enabled &= self.0 == "nostr";
            for d in fileshare_discovery::build(&dc, &setup.identity) {
                setup.discovery(d);
            }
            Ok(())
        }
    }

    /// Backend tuning for the decentralised discovery crate: `[discovery.backends.*]`
    /// tables in the daemon config, with the simple `discovery.<name>` booleans
    /// (and `discovery.nostr_relays`) taking precedence.
    fn discovery_backend_config(cfg: &DaemonConfig) -> DiscoveryConfig {
        let mut dc: DiscoveryConfig =
            match toml::Value::Table(cfg.discovery.backends.clone()).try_into() {
                Ok(dc) => dc,
                Err(e) => {
                    tracing::warn!("invalid [discovery.backends] config, using defaults: {e}");
                    DiscoveryConfig::default()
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
}
