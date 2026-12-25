use super::rendezvous::Servers;
use crate::{
    config::{DaemonConfig, TurnServerEntry},
    module::{Module, Setup},
};
use async_trait::async_trait;
use fileshare_core::Result;
use fileshare_ipc::module::{Capability, Kind, Manifest};
use fileshare_nat::{turn::TurnEndpoint, IceTransport, QuicTransport};
use fileshare_rendezvous::client::RendezvousClient;
use std::sync::Arc;

/// Direct connections through NATs (`transports.ice`), over QUIC's socket and
/// agreed on through the rendezvous servers.
pub struct Ice;

#[async_trait]
impl Module for Ice {
    fn about(&self) -> Manifest {
        Manifest::built_in(
            "ice",
            Kind::Transport,
            "ICE",
            "Direct connections through home routers, agreed on through the rendezvous servers. Needs QUIC.",
            &[Capability::Connect],
        )
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.transports.ice
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        let cfg = setup.config();
        let Some(quic) = setup.shared::<QuicTransport>() else {
            tracing::warn!("transports.ice=true needs transports.quic=true");
            return Ok(());
        };
        let Servers(servers) = setup.shared().unwrap_or_default();
        for (url, client) in servers {
            let turn = Turn {
                servers: cfg.transports.turn_servers.clone(),
                issued: client.clone(),
            };
            let ice_cfg = fileshare_nat::IceConfig {
                stun_servers: cfg.transports.stun_servers.clone(),
                turn_source: Some(Arc::new(turn)),
                allow_port_spray: cfg.transports.allow_port_spray,
                ..Default::default()
            };
            match IceTransport::new(
                quic.clone(),
                setup.identity.peer_id(),
                url_authority(&url),
                Arc::new(RendezvousSignaling(client)),
                ice_cfg,
            ) {
                Ok(ice) => setup.transport(ice),
                Err(e) => tracing::warn!(%url, "failed to start ICE transport: {e}"),
            }
        }
        Ok(())
    }
}

/// Bridges rendezvous signalling to the ICE transport.
struct RendezvousSignaling(RendezvousClient);

#[async_trait]
impl fileshare_nat::Signaling for RendezvousSignaling {
    async fn send(
        &self,
        to: fileshare_core::PeerId,
        msg: serde_json::Value,
    ) -> fileshare_core::Result<()> {
        self.0.send_signal(to, msg).await
    }
    fn incoming(&self) -> fileshare_nat::ice::Signals {
        let stream = self.0.signals();
        Box::pin(futures::stream::unfold(stream, |mut s| async move {
            s.recv().await.map(|item| (item, s))
        }))
    }
}

/// The TURN servers in the settings, and those of a rendezvous server with its
/// short-lived logins.
struct Turn {
    servers: Vec<TurnServerEntry>,
    issued: RendezvousClient,
}

#[async_trait]
impl fileshare_nat::TurnSource for Turn {
    async fn endpoints(&self) -> Vec<TurnEndpoint> {
        let set = self.servers.iter().cloned();
        let set = set.map(|t| (Some(t.server), t.username, t.password));
        let issued = self.issued.turn_credentials().await.unwrap_or_default();
        let issued = issued.iter().flat_map(|c| {
            let of = |url| {
                let login = (c.username.clone(), c.password.clone());
                (turn_udp_authority(url), login.0, login.1)
            };
            c.urls.iter().map(|url| of(url)).collect::<Vec<_>>()
        });
        let mut out = Vec::new();
        for (server, username, password) in set.chain(issued) {
            let Some(server) = server else { continue };
            // One with IPv4 and one with IPv6. It uses what it can reach.
            let found = tokio::net::lookup_host(server).await;
            let found: Vec<_> = found.into_iter().flatten().collect();
            let of = |v4| found.iter().find(|a| a.is_ipv4() == v4);
            out.extend(
                [true, false]
                    .into_iter()
                    .filter_map(of)
                    .map(|addr| TurnEndpoint::new(*addr, username.clone(), password.clone())),
            );
        }
        out
    }
}

/// `turn:host[:port][?transport=udp]` -> `host:port`. Native ICE speaks
/// TURN over UDP only, so `turns:` and `transport=tcp` are skipped.
fn turn_udp_authority(url: &str) -> Option<String> {
    let rest = url.strip_prefix("turn:")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let (host, query) = rest.split_once('?').unwrap_or((rest, ""));
    if query
        .split('&')
        .any(|kv| kv.eq_ignore_ascii_case("transport=tcp"))
        || host.is_empty()
        || host.contains('@')
    {
        return None;
    }
    let has_port = match host.rsplit_once(':') {
        Some((h, p)) => {
            !(h.starts_with('[') && !h.ends_with(']'))
                && !p.contains(']')
                && p.parse::<u16>().is_ok()
        }
        None => false,
    };
    Some(if has_port {
        host.to_string()
    } else {
        format!("{host}:3478")
    })
}

/// `ws://host:port/v2/ws` -> `host:port`.
fn url_authority(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

#[cfg(test)]
mod tests {
    use super::turn_udp_authority;

    #[test]
    fn turn_urls_to_udp_authorities() {
        assert_eq!(
            turn_udp_authority("turn:fs.example:3479").as_deref(),
            Some("fs.example:3479")
        );
        assert_eq!(
            turn_udp_authority("turn:fs.example").as_deref(),
            Some("fs.example:3478")
        );
        assert_eq!(
            turn_udp_authority("turn:fs.example:3478?transport=udp").as_deref(),
            Some("fs.example:3478")
        );
        assert_eq!(
            turn_udp_authority("turn:[2001:db8::1]:3479").as_deref(),
            Some("[2001:db8::1]:3479")
        );
        assert_eq!(
            turn_udp_authority("turn:[2001:db8::1]").as_deref(),
            Some("[2001:db8::1]:3478")
        );
        assert_eq!(turn_udp_authority("turn:fs.example?transport=tcp"), None);
        assert_eq!(turn_udp_authority("turns:fs.example:5349"), None);
        assert_eq!(turn_udp_authority("stun:fs.example"), None);
    }
}
