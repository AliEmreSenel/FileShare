//! FileShare over a module: what the module of `module://<id>/...` connects,
//! FileShare runs its own session over, as over any other transport. And the
//! devices modules find.

use super::Modules;
use async_trait::async_trait;
use fileshare_core::{
    discovery::{first_answers, Discovery, SignedPeerRecord},
    transport::{Address, Link, LinkInfo, Transport, LAST_RESORT},
    Error, PeerId, Result,
};
use fileshare_ipc::module::{self, doors, Capability, Find, Stream};
use futures::future::join_all;
use serde::de::DeserializeOwned;
use std::{future::Future, sync::Arc, time::Duration};
use tokio::time::timeout;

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
    fn address_priority(&self, at: &Address) -> i32 {
        match at.rest().split_once('/') {
            Some((id, _)) if self.0.is_direct(id) => 0,
            _ => LAST_RESORT,
        }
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

/// How long modules have to answer. The other ways to find devices, and to be
/// found, don't wait for one that doesn't.
const WITHIN: Duration = Duration::from_secs(20);
/// What's nearby they know already.
const NEARBY_WITHIN: Duration = Duration::from_secs(2);

impl ThroughModules {
    /// Ask all that find devices. What goes wrong in one is its own business.
    fn ask<'a, T: DeserializeOwned + 'a>(
        &'a self,
        method: &'static str,
        what: Find,
        within: Duration,
    ) -> impl Iterator<Item = impl Future<Output = Result<T>> + 'a> + 'a {
        let ids = self.0.those_that_can(Capability::Discover);
        ids.into_iter().map(move |id| {
            let what = what.clone();
            async move {
                let answer = async { self.0.link(&id)?.call(method, what).await };
                let answer = match timeout(within, answer).await {
                    Ok(answer) => answer.map_err(|e| Error::Other(e.to_string())),
                    Err(_) => Err(Error::Other("no answer".into())),
                };
                answer.inspect_err(|e| tracing::debug!(module = id, "{method}: {e}"))
            }
        })
    }

    /// Not finding any isn't a failure.
    async fn find(&self, method: &'static str, what: Find) -> Result<Vec<SignedPeerRecord>> {
        let only = what.peer;
        let within = match method {
            module::NEARBY => NEARBY_WITHIN,
            _ => WITHIN,
        };
        Ok(first_answers(self.ask(method, what, within), only).await)
    }

    /// `None` if there's none to ask. An error if all of them fail.
    async fn tell(&self, method: &'static str, what: Find) -> Option<Result<()>> {
        let told = join_all(self.ask::<bool>(method, what, WITHIN)).await;
        let done = told.into_iter().map(|told| told.map(drop));
        done.reduce(Result::or)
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
        self.tell(module::PUBLISH, what).await.unwrap_or(Ok(()))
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
        let claimed = join_all(self.ask(module::CLAIM_NAMEPLATE, what, WITHIN)).await;
        let none = || Error::Unsupported("no module allocates nameplates".into());
        claimed.into_iter().flatten().next().ok_or_else(none)
    }
    async fn publish_nameplate(&self, nameplate: &str, record: &SignedPeerRecord) -> Result<()> {
        let what = Find {
            record: Some(record.clone()),
            nameplate: Some(nameplate.into()),
            ..Find::default()
        };
        let told = self.tell(module::PUBLISH_NAMEPLATE, what).await;
        told.unwrap_or_else(|| Err(Error::Unsupported("no module does that".into())))
    }
    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        self.find(module::LOOKUP_NAMEPLATE, named(nameplate)).await
    }
    async fn release_nameplate(&self, nameplate: &str) {
        self.tell(module::RELEASE_NAMEPLATE, named(nameplate)).await;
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
