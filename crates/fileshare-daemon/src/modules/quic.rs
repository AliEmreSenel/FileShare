use crate::module::{Module, Setup};
use async_trait::async_trait;
use fileshare_core::Result;
use fileshare_ipc::module::{Capability, Kind, Manifest};
use fileshare_nat::QuicTransport;
use std::net::SocketAddr;

/// QUIC (`transports.quic`). Shares its [`QuicTransport`], whose UDP socket
/// ICE uses too.
pub struct Quic;

#[async_trait]
impl Module for Quic {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "quic",
            Kind::Transport,
            "QUIC",
            "Direct connections over UDP.",
            &[Capability::Connect],
        )
    }
    fn setting(&self) -> Option<&'static str> {
        Some("transports.quic")
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let bind = setup.config().transports.quic_bind;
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
