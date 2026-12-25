//! Renewable IPv4 router forwarding on the QUIC UDP port.

use std::{net::SocketAddr, num::NonZeroU16, time::Duration};

use fileshare_core::{Error, Result};
use port_control_client::{Config, Method, PortMapping, Protocol};

use crate::{candidate::public_ip, quic::QuicTransport};

pub use port_control_client::{Mapping, Status};

/// Holding this handle keeps the lease alive. Dropping it schedules removal.
pub struct RouterMapping(PortMapping);

impl RouterMapping {
    pub fn start(quic: &QuicTransport) -> Result<Self> {
        let addr = quic.local_addr()?;
        if addr.ip().is_loopback() || (addr.is_ipv6() && !quic.path.hub.dual_stack()) {
            return Err(Error::Unsupported(
                "router mapping requires a non-loopback IPv4 socket".into(),
            ));
        }
        let port = NonZeroU16::new(addr.port()).ok_or_else(|| Error::malformed("UDP port zero"))?;
        let config = Config::new(Protocol::Udp, port)
            .methods([Method::Pcp, Method::NatPmp, Method::Upnp])
            .description("FileShare QUIC")
            .lifetime(Duration::from_secs(1800));
        Ok(Self(PortMapping::start(config)))
    }

    /// Forward a TCP port (e.g. a peer relay's WebSocket listener).
    pub fn start_tcp(port: u16, description: &str) -> Result<Self> {
        let port = NonZeroU16::new(port).ok_or_else(|| Error::malformed("TCP port zero"))?;
        let config = Config::new(Protocol::Tcp, port)
            .methods([Method::Pcp, Method::NatPmp, Method::Upnp])
            .description(description)
            .lifetime(Duration::from_secs(1800));
        Ok(Self(PortMapping::start(config)))
    }

    pub fn address(&self) -> Option<SocketAddr> {
        self.0.mapping().map(|mapping| mapping.external.into())
    }

    /// Where it's reached from the internet, unless there's another router
    /// behind this one.
    pub fn public_address(&self) -> Option<SocketAddr> {
        self.address().filter(|a| public_ip(a.ip()))
    }

    pub fn status(&self) -> Status {
        self.0.status()
    }

    pub fn watch(&self) -> tokio::sync::watch::Receiver<Option<Mapping>> {
        self.0.watch()
    }

    pub fn refresh(&self) {
        self.0.refresh();
    }

    pub async fn stop(&self) {
        self.0.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[tokio::test]
    #[ignore = "requires a router with PCP, NAT-PMP, or UPnP enabled; creates a temporary mapping"]
    async fn live_router_mapping() {
        let quic = QuicTransport::bind("0.0.0.0:0".parse().unwrap()).unwrap();
        let mapping = RouterMapping::start(&quic).unwrap();
        let mut watch = mapping.watch();
        let grant = timeout(Duration::from_secs(15), watch.wait_for(Option::is_some)).await;
        assert!(grant.is_ok(), "{:?}", mapping.status());
        assert!(mapping.address().is_some());
        mapping.stop().await;
    }
}
