use crate::{
    config::DaemonConfig,
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_core::{transport::tcp::TcpTransport, Result};
use fileshare_ipc::module::{Capability, Kind, Manifest};

/// Plain TCP (`transports.tcp`).
pub struct Tcp;

#[async_trait]
impl Module for Tcp {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "tcp",
            Kind::Transport,
            "TCP",
            "Direct connections, on the same network or to an open port.",
            &[Capability::Connect],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.transports.tcp
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let bind = setup.config().transports.tcp_bind;
        match bind.parse() {
            Ok(bind) => {
                let port_in = Some(setup.state_dir.join("tcp-port"));
                setup.transport(TcpTransport { bind, port_in });
            }
            Err(e) => tracing::warn!(%bind, "no TCP: {e}"),
        }
        Ok(())
    }
}
