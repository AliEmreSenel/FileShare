use crate::{
    config::DaemonConfig,
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_core::Result;
use fileshare_ipc::module::{Capability, Kind, Manifest};
use fileshare_webrtc::{Config, TurnServer, WebRtcTransport};

/// WebRTC data channels (`transports.webrtc`), which browsers speak too.
pub struct WebRtc;

#[async_trait]
impl Module for WebRtc {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "webrtc",
            Kind::Transport,
            "WebRTC",
            "Connections that web browsers can make too.",
            &[Capability::Connect],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.transports.webrtc
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let cfg = setup.config();
        let turn = cfg.transports.turn_servers.into_iter();
        let config = Config {
            stun_servers: cfg.transports.stun_servers,
            turn_servers: turn
                .map(|t| TurnServer {
                    server: t.server,
                    username: t.username,
                    password: t.password,
                })
                .collect(),
            ..Default::default()
        };
        let servers = &cfg.discovery.rendezvous_servers;
        match WebRtcTransport::start(servers, &setup.identity, config) {
            Ok(webrtc) => setup.transport(webrtc),
            Err(e) => tracing::warn!("failed to start WebRTC: {e}"),
        }
        Ok(())
    }
}
