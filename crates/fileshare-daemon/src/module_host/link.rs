//! FileShare over a module: what the module of `module://<id>/...` connects,
//! FileShare runs its own session over, as over any other transport.

use super::Modules;
use async_trait::async_trait;
use fileshare_core::{
    transport::{Address, Link, LinkInfo, Transport, LAST_RESORT},
    Error, Result,
};
use fileshare_ipc::module::{self, doors, Stream};
use std::sync::Arc;

pub const SCHEME: &str = "module";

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

/// Dials through whichever modules there are.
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
