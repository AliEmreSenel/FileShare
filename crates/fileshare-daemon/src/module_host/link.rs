//! FileShare over a module: what the module of `module://<id>/...` connects,
//! FileShare runs its own session over, as over any other transport. And the
//! devices modules find.

use super::Modules;
use async_trait::async_trait;
use fileshare_core::{
    discovery::{Discovery, SignedPeerRecord},
    transport::{Address, Link, LinkInfo, Transport, LAST_RESORT},
    Error, PeerId, Result,
};
use fileshare_ipc::module::{self, doors, Capability, Find, Stream};
use serde::de::DeserializeOwned;
use std::sync::Arc;

pub const SCHEME: &str = "module";

pub fn address(module: &str, to: &str) -> Result<Address> {
    Address::new(format!("{SCHEME}://{module}/{to}"))
}

pub fn link(module: &str, to: &str, relayed: bool, stream: Stream) -> Link {
    Link {
        io: stream,
        info: LinkInfo {
            transport: module.to_string(),
            remote: format!("{SCHEME}://{module}/{to}"),
            relayed,
            via: None,
        },
    }
}

/// Dials through, and finds devices with, whichever modules there are.
pub struct ThroughModules(pub Arc<Modules>);

#[async_trait]
impl Transport for ThroughModules {
    fn name(&self) -> &'static str {
        SCHEME
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec![SCHEME]
    }
    fn address_priority(&self, _: &Address) -> i32 {
        LAST_RESORT
    }
    async fn dial(&self, addr: &Address) -> Result<Link> {
        let no = |e: &dyn std::fmt::Display| Error::Other(format!("{addr}: {e}"));
        let (id, to) = (addr.rest().split_once('/')).ok_or_else(|| no(&"not an address"))?;
        let module = self.0.link(id).map_err(|e| no(&e))?;
        let (door, arrival) = doors::expect();
        let to_dial = to.to_string();
        let dial = module::Dial { to: to_dial, door };
        let dialed = module.call(module::DIAL, dial);
        let dialed: module::Dialed = dialed.await.map_err(|e| no(&e))?;
        Ok(link(id, to, dialed.relayed, arrival.come().await?))
    }
}

impl ThroughModules {
    /// Ask all that find devices. Not finding any isn't a failure, and what
    /// goes wrong in one is its own business.
    async fn ask<T: DeserializeOwned>(&self, method: &str, what: Find) -> Vec<T> {
        let ids = self.0.those_that_can(Capability::Discover);
        let asked = ids.into_iter().map(|id| {
            let what = what.clone();
            async move {
                let answer = async { self.0.link(&id)?.call(method, what).await };
                let answer = answer.await;
                if let Err(e) = &answer {
                    tracing::debug!(module = id, "{method}: {e}");
                }
                answer.ok()
            }
        });
        let all = futures::future::join_all(asked).await;
        all.into_iter().flatten().collect()
    }

    async fn find(&self, method: &str, what: Find) -> Result<Vec<SignedPeerRecord>> {
        let found: Vec<Vec<_>> = self.ask(method, what).await;
        Ok(found.concat())
    }

    /// `true` if any did it.
    async fn tell(&self, method: &str, what: Find) -> Result<()> {
        match self.ask::<bool>(method, what).await.is_empty() {
            true => Err(Error::Unsupported("no module does that".into())),
            false => Ok(()),
        }
    }
}

#[async_trait]
impl Discovery for ThroughModules {
    fn name(&self) -> &'static str {
        "modules"
    }
    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let record = Some(record.clone());
        let what = Find {
            record,
            ..Find::default()
        };
        self.ask::<bool>(module::PUBLISH, what).await;
        Ok(())
    }
    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        let what = Find {
            peer: Some(*peer),
            ..Find::default()
        };
        self.find(module::LOOKUP, what).await
    }
    async fn resolve_handle(&self, handle: &str) -> Result<Vec<SignedPeerRecord>> {
        let what = Find {
            handle: Some(handle.into()),
            ..Find::default()
        };
        self.find(module::HANDLE, what).await
    }
    async fn claim_nameplate(&self, record: &SignedPeerRecord) -> Result<String> {
        let what = Find {
            record: Some(record.clone()),
            ..Find::default()
        };
        let claimed = self.ask(module::CLAIM_NAMEPLATE, what).await;
        let none = || Error::Unsupported("no module allocates nameplates".into());
        claimed.into_iter().next().ok_or_else(none)
    }
    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        let what = Find {
            record: Some(record.clone()),
            nameplate: Some(nameplate.into()),
            ..Find::default()
        };
        self.tell(module::PUBLISH_NAMEPLATE, what).await
    }
    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        self.find(module::LOOKUP_NAMEPLATE, named(nameplate)).await
    }
    async fn release_nameplate(&self, nameplate: &str) {
        let _ = self.tell(module::RELEASE_NAMEPLATE, named(nameplate)).await;
    }
    async fn nearby(&self) -> Result<Vec<SignedPeerRecord>> {
        self.find(module::NEARBY, Find::default()).await
    }
}

fn named(nameplate: &str) -> Find {
    Find {
        nameplate: Some(nameplate.into()),
        ..Find::default()
    }
}
