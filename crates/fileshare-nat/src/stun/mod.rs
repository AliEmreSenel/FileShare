//! STUN messages, address discovery, and a reusable UDP Binding service.

pub mod codec;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use fileshare_core::{Error, Result};
use futures::future::join_all;
use tokio::time::timeout;

use crate::datagram::{canonical, DatagramSocket, Hub, NativeSocket};
use codec::{
    transaction_id, Builder, Class, Message, BINDING, CHANGE_REQUEST, MAPPED_ADDRESS,
    OTHER_ADDRESS, RESPONSE_ORIGIN, UNKNOWN_ATTRIBUTES, XOR_MAPPED_ADDRESS,
};

const MAX_SERVERS: usize = 8;
const MAX_REQUEST: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mapping {
    Direct,
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
    /// External mappings differ by destination; the exact scope is unknown.
    DestinationDependent,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Filtering {
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub struct Binding {
    pub server: SocketAddr,
    pub mapped: SocketAddr,
    pub other: Option<SocketAddr>,
}

#[derive(Debug)]
pub struct NatBehaviour {
    pub observations: Vec<Binding>,
    pub mapping: Mapping,
    pub filtering: Filtering,
}

#[derive(Clone)]
pub struct StunClient {
    hub: Arc<Hub>,
}

impl StunClient {
    pub fn bind(local: SocketAddr) -> Result<Self> {
        Ok(Self::from_socket(Arc::new(NativeSocket::bind(local)?)))
    }

    pub fn from_socket(socket: Arc<dyn DatagramSocket>) -> Self {
        Self::new(Hub::new(socket).0)
    }

    pub(crate) fn new(hub: Arc<Hub>) -> Self {
        Self { hub }
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.hub.local_addr()?)
    }

    pub async fn binding(&self, server: SocketAddr) -> Result<Binding> {
        self.binding_from(server, server, 0).await
    }

    async fn binding_from(
        &self,
        server: SocketAddr,
        expected: SocketAddr,
        change: u32,
    ) -> Result<Binding> {
        let id = transaction_id()?;
        let mut builder = Builder::new(Class::Request, BINDING, id)?;
        if change != 0 {
            builder.number(CHANGE_REQUEST, change)?;
        }
        let packet = self
            .hub
            .transaction(id, &builder.finish(true)?, server, expected)
            .await?;
        let response = Message::parse(&packet.data)?;
        if response.method != BINDING || response.class != Class::Success {
            return Err(Error::protocol(format!(
                "STUN Binding failed ({:?})",
                response.error_code()
            )));
        }
        if response
            .address(RESPONSE_ORIGIN)
            .is_some_and(|origin| canonical(origin) != packet.meta.source)
        {
            return Err(Error::protocol("STUN response origin mismatch"));
        }
        let mapped = response
            .address(XOR_MAPPED_ADDRESS)
            .or_else(|| response.address(MAPPED_ADDRESS))
            .map(canonical)
            .filter(|addr| {
                addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast()
            })
            .ok_or_else(|| Error::malformed("missing STUN mapped address"))?;
        Ok(Binding {
            server: packet.meta.source,
            mapped,
            other: response.address(OTHER_ADDRESS).map(canonical),
        })
    }

    /// Probe multiple servers in parallel and report heuristic mapping
    /// observations. Filtering is unknown without alternate-origin support.
    pub async fn discover(&self, servers: &[SocketAddr]) -> NatBehaviour {
        let observations = join_all(
            servers
                .iter()
                .take(MAX_SERVERS)
                .map(|&addr| self.binding(addr)),
        )
        .await
        .into_iter()
        .filter_map(Result::ok)
        .collect();
        self.heuristic(observations)
    }

    /// Sequential observations avoid mistaking concurrently assigned ports for
    /// an observed sequence. Stop at the total budget, retaining successful
    /// earlier observations for possible port prediction.
    pub(crate) async fn ordered(&self, servers: &[SocketAddr], budget: Duration) -> NatBehaviour {
        let deadline = tokio::time::Instant::now() + budget;
        let mut observations = Vec::new();
        for &server in servers.iter().take(MAX_SERVERS) {
            match tokio::time::timeout_at(deadline, self.binding(server)).await {
                Ok(Ok(response)) => observations.push(response),
                Ok(Err(_)) => {}
                Err(_) => break,
            }
        }
        self.heuristic(observations)
    }

    /// Run RFC 5780-style tests when the primary server advertises an alternate
    /// IP and port. Use a fresh socket before probing other destinations to
    /// avoid existing permissions biasing the filtering measurement.
    pub async fn classify(&self, servers: &[SocketAddr]) -> NatBehaviour {
        let Some((&primary, rest)) = servers.split_first() else {
            return self.heuristic(Vec::new());
        };
        let Ok(first) = self.binding(primary).await else {
            return self.discover(rest).await;
        };
        let Some(other) = first.other.filter(|addr| {
            addr.is_ipv4() == primary.is_ipv4()
                && addr.ip() != primary.ip()
                && addr.port() != 0
                && addr.port() != primary.port()
                && !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
        }) else {
            let more = self.discover(rest).await;
            let mut observations = vec![first];
            observations.extend(more.observations);
            return self.heuristic(observations);
        };

        // Test filtering before sending to either alternate endpoint.
        let alternate_port = SocketAddr::new(primary.ip(), other.port());
        let filtering = match self.binding_from(primary, other, 0b110).await {
            Ok(_) => Filtering::EndpointIndependent,
            Err(Error::Timeout) => match self.binding_from(primary, alternate_port, 0b010).await {
                Ok(_) => Filtering::AddressDependent,
                Err(Error::Timeout) if self.binding(primary).await.is_ok() => {
                    Filtering::AddressAndPortDependent
                }
                _ => Filtering::Unknown,
            },
            Err(_) => Filtering::Unknown,
        };

        let alternate_ip = SocketAddr::new(other.ip(), primary.port());
        let mut observations = vec![first];
        let mapping = if self.is_direct(first) {
            Mapping::Direct
        } else if let Ok(second) = self.binding(alternate_ip).await {
            observations.push(second);
            if first.mapped == second.mapped {
                Mapping::EndpointIndependent
            } else if let Ok(third) = self.binding(other).await {
                observations.push(third);
                if second.mapped == third.mapped {
                    Mapping::AddressDependent
                } else {
                    Mapping::AddressAndPortDependent
                }
            } else {
                Mapping::DestinationDependent
            }
        } else {
            Mapping::Unknown
        };
        let more = self.discover(rest).await;
        observations.extend(more.observations);
        NatBehaviour {
            mapping: if mapping == Mapping::Unknown {
                self.mapping(&observations)
            } else {
                mapping
            },
            filtering,
            observations,
        }
    }

    fn is_direct(&self, binding: Binding) -> bool {
        self.hub.local_addr().is_ok_and(|local| {
            canonical(local) == binding.mapped
                || (local.ip().is_unspecified()
                    && local.port() == binding.mapped.port()
                    && crate::candidate::host_candidates(local, self.hub.dual_stack())
                        .is_ok_and(|hosts| hosts.iter().any(|c| c.address == binding.mapped)))
        })
    }

    fn mapping(&self, observations: &[Binding]) -> Mapping {
        let mut independent = false;
        for (i, a) in observations.iter().enumerate() {
            for b in &observations[..i] {
                if a.server == b.server || a.server.is_ipv4() != b.server.is_ipv4() {
                    continue;
                }
                if a.mapped != b.mapped {
                    return if a.server.ip() == b.server.ip() {
                        Mapping::AddressAndPortDependent
                    } else {
                        Mapping::DestinationDependent
                    };
                }
                independent |= a.server.ip() != b.server.ip();
            }
        }
        if !observations.is_empty() && observations.iter().all(|&b| self.is_direct(b)) {
            Mapping::Direct
        } else if independent {
            Mapping::EndpointIndependent
        } else {
            Mapping::Unknown
        }
    }

    fn heuristic(&self, observations: Vec<Binding>) -> NatBehaviour {
        NatBehaviour {
            mapping: self.mapping(&observations),
            observations,
            filtering: Filtering::Unknown,
        }
    }
}

/// Produce a response to an unauthenticated UDP Binding request. Other
/// messages are ignored so a public service can multiplex STUN and TURN.
pub fn binding_response(request: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    if request.len() > MAX_REQUEST {
        return None;
    }
    let request = Message::parse(request).ok()?;
    if request.method != BINDING
        || request.class != Class::Request
        || request.attributes().any(|a| {
            matches!(
                a.kind,
                codec::MESSAGE_INTEGRITY | codec::MESSAGE_INTEGRITY_SHA256
            )
        })
    {
        return None;
    }

    let mut unknown: Vec<_> = request
        .fields()
        .filter(|a| a.kind < 0x8000 && a.kind != CHANGE_REQUEST)
        .map(|a| a.kind)
        .collect();
    unknown.sort_unstable();
    unknown.dedup();
    if !unknown.is_empty() {
        let mut reply = Builder::new(Class::Error, BINDING, request.transaction).ok()?;
        reply.error(420, "Unknown Attribute").ok()?;
        let attributes: Vec<_> = unknown.into_iter().flat_map(u16::to_be_bytes).collect();
        reply.field(UNKNOWN_ATTRIBUTES, &attributes).ok()?;
        return reply.finish(false).ok();
    }
    if request.field(CHANGE_REQUEST).is_some() && request.number(CHANGE_REQUEST) != Some(0) {
        let mut reply = Builder::new(Class::Error, BINDING, request.transaction).ok()?;
        reply.error(400, "Change request unsupported").ok()?;
        return reply.finish(false).ok();
    }

    let mut reply = Builder::new(Class::Success, BINDING, request.transaction).ok()?;
    reply.address(XOR_MAPPED_ADDRESS, canonical(peer)).ok()?;
    reply.finish(false).ok()
}

/// Run a UDP Binding service until cancelled or the socket closes.
pub async fn serve(socket: Arc<dyn DatagramSocket>) -> std::io::Result<()> {
    let mut buffer = vec![0; 65_535];
    loop {
        let request = socket.recv_from(&mut buffer).await?;
        let Some(reply) = buffer
            .get(..request.len)
            .and_then(|bytes| binding_response(bytes, request.source))
        else {
            continue;
        };
        let _ = timeout(
            Duration::from_secs(1),
            socket.send_to(&reply, request.source, request.destination_ip, None),
        )
        .await;
    }
}
