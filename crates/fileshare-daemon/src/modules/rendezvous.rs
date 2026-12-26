use super::relay;
use crate::{
    config::DaemonConfig,
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_core::{
    discovery::{first_answers, Discovery, SignedPeerRecord},
    Error, PeerId, Result,
};
use fileshare_ipc::module::{Capability, Kind, Manifest};
use fileshare_rendezvous::{
    client::{ClientConfig, RendezvousClient},
    pool::RelayPool,
};
use std::{future::Future, sync::Arc};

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
            || !cfg.relay.use_relays.is_empty()
            || cfg.relay.find_relays
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let cfg = setup.config();
        let mut template = ClientConfig::new("");
        template.passes =
            relay::parse_passes(&cfg.relay.passes, |who| *who == setup.identity.peer_id());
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
                    if cfg.transports.relay {
                        setup.advertise(pool.address_via(&client));
                    }
                    servers.0.push((url.clone(), client));
                    tracing::info!(%url, "registered rendezvous server");
                }
                Err(e) => tracing::warn!(%url, "invalid rendezvous server: {e}"),
            }
        }
        if cfg.discovery.rendezvous && !servers.0.is_empty() {
            let clients = servers.0.iter().map(|(_, client)| client.clone());
            setup.discovery(Arc::new(AllServers(clients.collect())));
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
        setup.share(pool.clone());
        setup.run(move |_, mut shut| async move {
            let _ = shut.wait_for(|shut| *shut).await;
            pool.shutdown();
        });
        Ok(())
    }
}

/// The servers together: what's on any of them is found, and what we say is on
/// all of them. A code is given out by one, the first that works, and is on
/// the others too unless someone else has it there.
struct AllServers(Vec<RendezvousClient>);

impl AllServers {
    /// Do something at each. It's done if one did it.
    async fn each<F: Future<Output = Result<()>>>(
        &self,
        what: impl Fn(RendezvousClient) -> F,
    ) -> Result<()> {
        let done = futures::future::join_all(self.0.iter().cloned().map(what)).await;
        let best = done.into_iter().reduce(|a, b| a.or(b));
        best.unwrap_or(Err(Error::Closed))
    }
}

#[async_trait]
impl Discovery for AllServers {
    fn name(&self) -> &'static str {
        "rendezvous"
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        self.each(|c| async move { Discovery::publish(&c, record).await })
            .await
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        let asked = self.0.iter().map(|c| c.lookup(peer));
        Ok(first_answers(asked, Some(*peer)).await)
    }

    async fn claim_nameplate(&self, record: &SignedPeerRecord) -> Result<String> {
        let mut why = Error::Closed;
        for (i, client) in self.0.iter().enumerate() {
            let nameplate = match Discovery::claim_nameplate(client, record).await {
                Ok(nameplate) => nameplate,
                Err(e) => {
                    why = e;
                    continue;
                }
            };
            for (_, other) in self.0.iter().enumerate().filter(|(j, _)| *j != i) {
                let (other, nameplate, record) = (other.clone(), nameplate.clone(), record.clone());
                tokio::spawn(async move { other.publish_nameplate(&nameplate, &record).await });
            }
            return Ok(nameplate);
        }
        Err(why)
    }

    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        self.each(|c| async move { c.publish_nameplate(nameplate, record).await })
            .await
    }

    async fn release_nameplate(&self, nameplate: &str) {
        let release = |c: RendezvousClient| async move {
            Discovery::release_nameplate(&c, nameplate).await;
            Ok(())
        };
        let _ = self.each(release).await;
    }

    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        let asked = self.0.iter().map(|c| c.lookup_nameplate(nameplate));
        Ok(first_answers(asked, None).await)
    }
}
