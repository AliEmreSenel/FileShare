use crate::module::{Module, Setup};
use async_trait::async_trait;
use fileshare_core::Result;
use fileshare_nat::QuicTransport;
use std::net::SocketAddr;

/// QUIC (`transports.quic`). Shares its [`QuicTransport`], whose UDP socket
/// ICE uses too.
pub struct Quic;

#[async_trait]
impl Module for Quic {
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let cfg = setup.config().transports;
        if !cfg.quic {
            return Ok(());
        }
        let bind = cfg.quic_bind;
        let bound = match bind.parse::<SocketAddr>() {
            Ok(addr) => QuicTransport::bind(addr).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match bound {
            Ok(quic) => {
                setup.transport(quic.clone());
                setup.share(quic);
            }
            Err(e) => tracing::warn!(%bind, "no QUIC: {e}"),
        }
        Ok(())
    }
}
