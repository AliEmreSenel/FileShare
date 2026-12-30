//! Finding devices without a server: on the local network, in the BitTorrent
//! and Kademlia DHTs, and through Nostr relays (crate `fileshare-discovery`).

#[cfg(feature = "discovery-lan")]
pub type LanHandle = std::sync::Arc<fileshare_discovery::LanDiscovery>;
#[cfg(all(feature = "rendezvous", not(feature = "discovery-lan")))]
#[derive(Clone)]
pub struct LanHandle;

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
    use fileshare_ipc::module::{Capability, Kind, Manifest};

    /// The local network (`discovery.lan`). Shares its [`super::LanHandle`],
    /// which peer relays announce themselves on.
    #[cfg(feature = "discovery-lan")]
    pub struct Lan;

    #[cfg(feature = "discovery-lan")]
    #[async_trait]
    impl Module for Lan {
        fn about(&self) -> Manifest {
            Manifest::built_in(
                "lan",
                Kind::Discovery,
                "Local network",
                "Finds devices on the same network.",
                &[Capability::Discover],
            )
        }
        fn setting(&self) -> Option<&'static str> {
            Some("discovery.lan")
        }
        async fn register(&self, setup: &mut Setup) -> Result<()> {
            let tuning = settings(&setup.config()).lan;
            match fileshare_discovery::LanDiscovery::new(
                tuning,
                &setup.identity,
                setup.circle.clone(),
            ) {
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
        fn about(&self) -> Manifest {
            let (name, description) = match self.0 {
                "mainline" => (
                    "BitTorrent DHT",
                    "Finds devices on the internet without a server, among BitTorrent's users.",
                ),
                "kad" => (
                    "IPFS DHT",
                    "Finds devices on the internet without a server, among IPFS's users.",
                ),
                _ => (
                    "Nostr",
                    "Finds devices on the internet through public Nostr relays.",
                ),
            };
            let can = [Capability::Discover];
            Manifest::built_in(self.0, Kind::Discovery, name, description, &can)
        }
        fn setting(&self) -> Option<&'static str> {
            Some(match self.0 {
                "mainline" => "discovery.mainline",
                "kad" => "discovery.kad",
                _ => "discovery.nostr",
            })
        }
        async fn register(&self, setup: &mut Setup) -> Result<()> {
            let mut dc = settings(&setup.config());
            dc.lan.enabled = false;
            dc.mainline.enabled &= self.0 == "mainline";
            dc.kad.enabled &= self.0 == "kad";
            dc.nostr.enabled &= self.0 == "nostr";
            for d in fileshare_discovery::build(&dc, &setup.identity, setup.circle.clone()) {
                setup.discovery(d);
            }
            Ok(())
        }
    }

    /// Backend tuning for the decentralised discovery crate: `[discovery.backends.*]`
    /// tables in the daemon config, with the simple `discovery.<name>` booleans
    /// (and `discovery.nostr_relays`) taking precedence.
    pub(crate) fn settings(cfg: &DaemonConfig) -> DiscoveryConfig {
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
        dc.mainline.known_nodes = Some(cfg.resolve_dirs().0.join("dht-nodes"));
        dc.kad.enabled = cfg.discovery.kad;
        dc.nostr.enabled = cfg.discovery.nostr;
        if !cfg.discovery.nostr_relays.is_empty() {
            dc.nostr.relays = cfg.discovery.nostr_relays.clone();
        }
        dc
    }

    /// The Nostr relays where peer relays are looked for and announced: the
    /// ones devices are found through, or those that were named.
    #[cfg(feature = "discovery-nostr")]
    pub(crate) fn nostr_relays(cfg: &DaemonConfig) -> Vec<String> {
        let used = cfg.discovery.nostr || !cfg.discovery.nostr_relays.is_empty();
        match used {
            true => settings(cfg).nostr.relays,
            false => Vec::new(),
        }
    }
}
