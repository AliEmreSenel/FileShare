//! Candidate gathering for the UDP socket used by QUIC and ICE.

use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
};

use serde::{Deserialize, Serialize};

use crate::{datagram::canonical, quic::QuicTransport, stun::NatBehaviour};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Host,
    Tunnel,
    ServerReflexive,
    PortMapped,
    Relay,
}

impl Kind {
    pub fn priority(self) -> u16 {
        match self {
            Self::Host => 500,
            Self::PortMapped => 400,
            Self::ServerReflexive => 300,
            Self::Tunnel => 200,
            Self::Relay => 100,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub address: SocketAddr,
    pub kind: Kind,
}

impl Candidate {
    pub(crate) fn priority(self) -> u16 {
        self.kind.priority() + u16::from(self.address.is_ipv6())
    }
}

#[derive(Debug)]
pub struct Gathered {
    pub candidates: Vec<Candidate>,
    pub nat: NatBehaviour,
}

impl QuicTransport {
    /// Gather addresses for the QUIC socket. With router mapping enabled,
    /// supply the currently granted address from a live port-mapping handle.
    pub async fn gather(
        &self,
        stun_servers: &[SocketAddr],
        mapped: Option<SocketAddr>,
    ) -> fileshare_core::Result<Gathered> {
        let local = self.local_addr()?;
        let nat = self.stun().discover(stun_servers).await;
        Ok(Gathered {
            candidates: combine(
                host_candidates(local, self.path.hub.dual_stack())?,
                &nat,
                mapped,
            ),
            nat,
        })
    }
}

/// Gather addresses this socket can receive on. Link-local addresses are
/// skipped because an interface scope identifier is local to each host.
pub fn host_candidates(bind: SocketAddr, dual_stack: bool) -> io::Result<Vec<Candidate>> {
    let bind = canonical(bind);
    if !bind.ip().is_unspecified() {
        return Ok(if ordinary_address(bind) {
            vec![Candidate {
                address: bind,
                kind: Kind::Host,
            }]
        } else {
            Vec::new()
        });
    }

    let interfaces = if_addrs::get_if_addrs()?;
    let mut found = Vec::new();
    for interface in interfaces {
        if interface.is_link_local()
            || matches!(interface.oper_status, if_addrs::IfOperStatus::Down)
            || (bind.is_ipv4() != interface.ip().is_ipv4() && !dual_stack)
        {
            continue;
        }
        let name = interface.name.to_ascii_lowercase();
        let kind = if interface.is_p2p()
            || [
                "tun",
                "tap",
                "utun",
                "wg",
                "tailscale",
                "wireguard",
                "vpn",
                "zt",
                "ppp",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            Kind::Tunnel
        } else {
            Kind::Host
        };
        let address = canonical(SocketAddr::new(interface.ip(), bind.port()));
        if ordinary_address(address) {
            found.push(Candidate { address, kind });
        }
    }

    sort_dedup(&mut found);
    Ok(found)
}

pub(crate) fn combine(
    mut host: Vec<Candidate>,
    nat: &NatBehaviour,
    mapped: Option<SocketAddr>,
) -> Vec<Candidate> {
    host.extend(nat.observations.iter().map(|response| Candidate {
        address: response.mapped,
        kind: Kind::ServerReflexive,
    }));
    host.extend(mapped.map(|address| Candidate {
        address: canonical(address),
        kind: Kind::PortMapped,
    }));
    sort_dedup(&mut host);
    host
}

pub(crate) fn sort_dedup(candidates: &mut Vec<Candidate>) {
    candidates.sort_by_key(|c| {
        (
            c.address.ip().is_loopback(),
            std::cmp::Reverse(c.priority()),
            c.address,
        )
    });
    let mut seen = HashSet::new();
    candidates.retain(|c| seen.insert(c.address));
}

pub(crate) fn ordinary_address(addr: SocketAddr) -> bool {
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return false;
    }
    match addr {
        SocketAddr::V4(addr) => {
            let first = addr.ip().octets()[0];
            first != 0 && first < 224 && !addr.ip().is_link_local() && !addr.ip().is_broadcast()
        }
        SocketAddr::V6(addr) => addr.scope_id() == 0 && !addr.ip().is_unicast_link_local(),
    }
}

pub(crate) fn public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            a != 0
                && a < 224
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && (a != 100 || !(64..=127).contains(&b))
                && (a != 198 || !(18..=19).contains(&b))
                && (a != 192 || b != 0 || ip.octets()[2] != 0)
        }
        IpAddr::V6(ip) => {
            let bytes = ip.octets();
            // The currently assigned IPv6 global-unicast block. Exclude
            // documentation and transition prefixes from relay targets.
            bytes[0] & 0xe0 == 0x20
                && bytes[..4] != [0x20, 1, 0x0d, 0xb8]
                && bytes[..4] != [0x20, 1, 0, 0]
                && bytes[..2] != [0x20, 2]
        }
    }
}
