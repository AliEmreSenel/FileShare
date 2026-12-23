use crate::module::{Module, Setup};
use async_trait::async_trait;
use fileshare_core::{transport::tcp::TcpTransport, Error, Result};

/// Plain TCP (`transports.tcp`).
pub struct Tcp;

#[async_trait]
impl Module for Tcp {
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let cfg = setup.config().transports;
        if cfg.tcp {
            let bind = cfg.tcp_bind.parse().map_err(|e| {
                Error::malformed(format!(
                    "invalid transports.tcp_bind {:?}: {e}",
                    cfg.tcp_bind
                ))
            })?;
            setup.transport(TcpTransport { bind });
        }
        Ok(())
    }
}
