use super::relay;
use crate::{
    config::DaemonConfig,
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_core::Result;
use fileshare_ipc::module::{Capability, Kind, Manifest};
use fileshare_rendezvous::{
    client::{ClientConfig, RendezvousClient},
    pool::RelayPool,
};
use std::sync::Arc;

/// The rendezvous servers in use, by URL.
#[derive(Clone, Default)]
pub struct Servers(pub Vec<(String, RendezvousClient)>);

/// Rendezvous servers, to find devices and for the modules that go through
/// them, and the relays among them and others (`transports.relay`,
/// `relay.use_relays`). Shares [`Servers`] and the [`RelayPool`].
pub struct Rendezvous;

#[async_trait]
impl Module for Rendezvous {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "rendezvous",
            Kind::Discovery,
            "Rendezvous servers",
            "Finds devices on the internet through servers, which also relay what can't connect directly.",
            &[Capability::Discover, Capability::Connect],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.discovery.rendezvous
            || cfg.transports.relay
            || cfg.mailbox.enabled
            || cfg.transports.ice
            || cfg.transports.webrtc
            || !cfg.relay.use_relays.is_empty()
            || cfg.relay.find_relays
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let cfg = setup.config();
        let mut template = ClientConfig::new("");
        template.passes = relay::parse_passes(&cfg.relay.passes, &setup.identity);
        let pool = RelayPool::new(setup.identity.clone(), template);
        let mut servers = Servers::default();
        for url in &cfg.discovery.rendezvous_servers {
            let added = if cfg.transports.relay {
                pool.add_home(url, None)
            } else {
                pool.add_quiet(url, None)
            };
            match added {
                Ok(client) => {
                    if cfg.discovery.rendezvous {
                        setup.discovery(Arc::new(client.clone()));
                    }
                    if cfg.transports.relay {
                        setup.advertise(pool.address_via(&client));
                    }
                    servers.0.push((url.clone(), client));
                    tracing::info!(%url, "registered rendezvous server");
                }
                Err(e) => tracing::warn!(%url, "invalid rendezvous server: {e}"),
            }
        }
        // Peer relays we stay reachable through: "ws://host:port[/v2/ws]#<relay id>".
        for spec in &cfg.relay.use_relays {
            match relay::parse_relay_spec(spec) {
                Ok((url, pin)) => match pool.add_home(&url, pin) {
                    Ok(client) => {
                        setup.advertise(pool.address_via(&client));
                        tracing::info!(%url, pinned = pin.is_some(), "using peer relay");
                    }
                    Err(e) => tracing::warn!(%url, "invalid peer relay: {e}"),
                },
                Err(e) => tracing::warn!(spec, "invalid relay.use_relays entry: {e}"),
            }
        }
        if cfg.transports.relay || !cfg.relay.use_relays.is_empty() || cfg.relay.find_relays {
            setup.transport(pool.clone());
        }
        for url in &cfg.relay.starred_relays {
            if let Err(e) = pool.set_starred(url, true) {
                tracing::warn!(url, "ignoring invalid starred relay entry: {e}");
            }
        }
        setup.share(servers);
        setup.share(pool);
        Ok(())
    }
}
