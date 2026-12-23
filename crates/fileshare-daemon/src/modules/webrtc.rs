use crate::module::{Module, Setup};
use async_trait::async_trait;
use fileshare_core::Result;
use fileshare_webrtc::{Config, TurnServer, WebRtcTransport};

/// WebRTC data channels (`transports.webrtc`), which browsers speak too.
pub struct WebRtc;

#[async_trait]
impl Module for WebRtc {
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let cfg = setup.config();
        if !cfg.transports.webrtc {
            return Ok(());
        }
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
