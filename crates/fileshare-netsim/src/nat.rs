//! NAT and firewall models: full-cone, address-restricted, port-restricted,
//! symmetric (random and sequential), hairpinning, mapping timeouts, CGNAT,
//! and UDP-blocking firewalls.

use crate::rng::SimRng;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::Instant;

/// Packet transport protocol for NAT/firewall classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketProto {
    Udp,
    Tcp,
}

/// NAT mapping and filtering behavior (RFC 4787 taxonomy).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NatKind {
    /// Endpoint-independent mapping, endpoint-independent filtering.
    FullCone,
    /// Endpoint-independent mapping, address-dependent filtering.
    AddressRestricted,
    /// Endpoint-independent mapping, address-and-port-dependent filtering.
    PortRestricted,
    /// Address-and-port-dependent mapping with random port allocation,
    /// address-and-port-dependent filtering.
    SymmetricRandom,
    /// Address-and-port-dependent mapping with sequential port allocation,
    /// address-and-port-dependent filtering.
    SymmetricSequential,
}

impl NatKind {
    /// All five NAT variants for exhaustive matrix testing.
    pub const ALL: [NatKind; 5] = [
        NatKind::FullCone,
        NatKind::AddressRestricted,
        NatKind::PortRestricted,
        NatKind::SymmetricRandom,
        NatKind::SymmetricSequential,
    ];

    pub fn is_symmetric(self) -> bool {
        matches!(self, Self::SymmetricRandom | Self::SymmetricSequential)
    }

    pub fn is_endpoint_independent_mapping(self) -> bool {
        !self.is_symmetric()
    }
}

/// Configuration for a simulated NAT device.
#[derive(Clone, Debug)]
pub struct NatConfig {
    pub kind: NatKind,
    pub public_ip: IpAddr,
    pub hairpinning: bool,
    pub mapping_timeout: Duration,
    /// Whether inbound packets refresh mapping expiry (`false` = outbound-only
    /// refresh per RFC 4787 REQ-6).
    pub refresh_on_inbound: bool,
    /// Ephemeral mapped port range `[port_min, port_max]`.
    pub port_min: u16,
    pub port_max: u16,
}

impl NatConfig {
    pub fn new(kind: NatKind, public_ip: IpAddr) -> Self {
        Self {
            kind,
            public_ip,
            hairpinning: true,
            mapping_timeout: Duration::from_secs(120),
            refresh_on_inbound: false,
            port_min: 10_000,
            port_max: 60_000,
        }
    }
}

/// Per-host or router firewall rules.
#[derive(Clone, Debug, Default)]
pub struct FirewallPolicy {
    /// Drop all UDP packets (inbound and outbound), forcing relay fallback.
    pub block_all_udp: bool,
    /// Drop all TCP packets (inbound and outbound).
    pub block_all_tcp: bool,
    /// Drop unsolicited inbound UDP unless host recently sent to source.
    pub stateful_udp_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct MappingKey {
    proto: PacketProto,
    priv_addr: SocketAddr,
    /// `Some(remote)` for symmetric NATs; `None` for endpoint-independent NATs.
    remote: Option<SocketAddr>,
}

#[derive(Clone, Debug)]
struct NatMapping {
    key: MappingKey,
    pub_port: u16,
    allowed_ips: HashSet<IpAddr>,
    allowed_endpoints: HashSet<SocketAddr>,
    last_active: Instant,
}

/// Stateful NAT router translating between a private side and a public side.
#[derive(Debug)]
pub struct NatRouter {
    pub cfg: NatConfig,
    mappings: HashMap<MappingKey, NatMapping>,
    by_pub_port: HashMap<(PacketProto, u16), Vec<MappingKey>>,
    next_seq_port: u16,
}

impl NatRouter {
    pub fn new(cfg: NatConfig) -> Self {
        let next_seq_port = cfg.port_min;
        Self {
            cfg,
            mappings: HashMap::new(),
            by_pub_port: HashMap::new(),
            next_seq_port,
        }
    }

    /// Remove expired mappings.
    pub fn prune(&mut self, now: Instant) {
        let timeout = self.cfg.mapping_timeout;
        let expired: Vec<MappingKey> = self
            .mappings
            .iter()
            .filter(|(_, m)| now.saturating_duration_since(m.last_active) > timeout)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(m) = self.mappings.remove(&k) {
                if let Some(vec) = self.by_pub_port.get_mut(&(k.proto, m.pub_port)) {
                    vec.retain(|x| x != &k);
                    if vec.is_empty() {
                        self.by_pub_port.remove(&(k.proto, m.pub_port));
                    }
                }
            }
        }
    }

    /// Current live mapping count (useful for assertions and diagnostics).
    pub fn mapping_count(&self, now: Instant) -> usize {
        self.mappings
            .values()
            .filter(|m| now.saturating_duration_since(m.last_active) <= self.cfg.mapping_timeout)
            .count()
    }

    /// Translate an outbound packet from `priv_src` going to `dst`.
    /// Returns the public mapped source address.
    pub fn translate_outbound(
        &mut self,
        proto: PacketProto,
        priv_src: SocketAddr,
        dst: SocketAddr,
        now: Instant,
        rng: &SimRng,
    ) -> SocketAddr {
        self.prune(now);
        let key = MappingKey {
            proto,
            priv_addr: priv_src,
            remote: if self.cfg.kind.is_symmetric() {
                Some(dst)
            } else {
                None
            },
        };

        if let Some(m) = self.mappings.get_mut(&key) {
            m.last_active = now;
            m.allowed_ips.insert(dst.ip());
            m.allowed_endpoints.insert(dst);
            return SocketAddr::new(self.cfg.public_ip, m.pub_port);
        }

        let pub_port = self.allocate_port(proto, priv_src, rng);
        let mut allowed_ips = HashSet::new();
        allowed_ips.insert(dst.ip());
        let mut allowed_endpoints = HashSet::new();
        allowed_endpoints.insert(dst);

        let mapping = NatMapping {
            key: key.clone(),
            pub_port,
            allowed_ips,
            allowed_endpoints,
            last_active: now,
        };
        self.mappings.insert(key.clone(), mapping);
        self.by_pub_port
            .entry((proto, pub_port))
            .or_default()
            .push(key);
        SocketAddr::new(self.cfg.public_ip, pub_port)
    }

    /// Translate an inbound packet from `remote_src` destined to `(public_ip, pub_dst_port)`.
    /// Returns `Some(priv_dst)` if permitted by filtering and a live mapping exists.
    pub fn translate_inbound(
        &mut self,
        proto: PacketProto,
        remote_src: SocketAddr,
        pub_dst: SocketAddr,
        now: Instant,
    ) -> Option<SocketAddr> {
        if pub_dst.ip() != self.cfg.public_ip {
            return None;
        }
        self.prune(now);
        let keys = self.by_pub_port.get(&(proto, pub_dst.port()))?.clone();
        for key in keys {
            let Some(m) = self.mappings.get_mut(&key) else {
                continue;
            };
            let allowed = match self.cfg.kind {
                NatKind::FullCone => true,
                NatKind::AddressRestricted => m.allowed_ips.contains(&remote_src.ip()),
                NatKind::PortRestricted => m.allowed_endpoints.contains(&remote_src),
                NatKind::SymmetricRandom | NatKind::SymmetricSequential => {
                    m.key.remote == Some(remote_src) && m.allowed_endpoints.contains(&remote_src)
                }
            };
            if allowed {
                if self.cfg.refresh_on_inbound {
                    m.last_active = now;
                }
                return Some(m.key.priv_addr);
            }
        }
        None
    }

    /// Lookup mapped public address for `priv_src` (without creating one).
    pub fn mapped_addr(
        &mut self,
        proto: PacketProto,
        priv_src: SocketAddr,
        dst: Option<SocketAddr>,
        now: Instant,
    ) -> Option<SocketAddr> {
        self.prune(now);
        let key = MappingKey {
            proto,
            priv_addr: priv_src,
            remote: if self.cfg.kind.is_symmetric() {
                dst
            } else {
                None
            },
        };
        self.mappings
            .get(&key)
            .map(|m| SocketAddr::new(self.cfg.public_ip, m.pub_port))
    }

    fn allocate_port(&mut self, proto: PacketProto, priv_src: SocketAddr, rng: &SimRng) -> u16 {
        let min = self.cfg.port_min;
        let max = self.cfg.port_max.max(min);
        let span = (max - min) as usize + 1;

        match self.cfg.kind {
            NatKind::SymmetricSequential => {
                for _ in 0..span {
                    let p = self.next_seq_port;
                    self.next_seq_port = if p >= max { min } else { p + 1 };
                    if !self.by_pub_port.contains_key(&(proto, p)) {
                        return p;
                    }
                }
            }
            NatKind::SymmetricRandom => {
                for _ in 0..64 {
                    let p = rng.gen_range_u16_inclusive(min, max);
                    if !self.by_pub_port.contains_key(&(proto, p)) {
                        return p;
                    }
                }
            }
            NatKind::FullCone | NatKind::AddressRestricted | NatKind::PortRestricted => {
                // Preserve private port if free (common home-router behavior),
                // otherwise pick a random free ephemeral port.
                if priv_src.port() >= min
                    && priv_src.port() <= max
                    && !self.by_pub_port.contains_key(&(proto, priv_src.port()))
                {
                    return priv_src.port();
                }
                for _ in 0..64 {
                    let p = rng.gen_range_u16_inclusive(min, max);
                    if !self.by_pub_port.contains_key(&(proto, p)) {
                        return p;
                    }
                }
            }
        }

        // Linear fallback if random probes collided.
        for p in min..=max {
            if !self.by_pub_port.contains_key(&(proto, p)) {
                return p;
            }
        }
        // Exhausted: reuse sequential port (rare in tests).
        min
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn nat_mapping_and_filtering_behaviors() {
        let rng = SimRng::new(42);
        let t0 = Instant::now();
        let priv_a = SocketAddr::new(ip(192, 168, 1, 10), 5000);
        let ext1 = SocketAddr::new(ip(1, 1, 1, 1), 4000);
        let ext2 = SocketAddr::new(ip(1, 1, 1, 1), 4001);
        let ext3 = SocketAddr::new(ip(2, 2, 2, 2), 4000);

        // FullCone: any external host can send to mapped port.
        let mut fc = NatRouter::new(NatConfig::new(NatKind::FullCone, ip(203, 0, 113, 1)));
        let mapped = fc.translate_outbound(PacketProto::Udp, priv_a, ext1, t0, &rng);
        assert_eq!(
            fc.translate_inbound(PacketProto::Udp, ext3, mapped, t0),
            Some(priv_a)
        );

        // AddressRestricted: ext2 (same IP, diff port) allowed; ext3 (diff IP) blocked.
        let mut ar = NatRouter::new(NatConfig::new(
            NatKind::AddressRestricted,
            ip(203, 0, 113, 2),
        ));
        let mapped = ar.translate_outbound(PacketProto::Udp, priv_a, ext1, t0, &rng);
        assert_eq!(
            ar.translate_inbound(PacketProto::Udp, ext2, mapped, t0),
            Some(priv_a)
        );
        assert_eq!(
            ar.translate_inbound(PacketProto::Udp, ext3, mapped, t0),
            None
        );

        // PortRestricted: only ext1 allowed.
        let mut pr = NatRouter::new(NatConfig::new(NatKind::PortRestricted, ip(203, 0, 113, 3)));
        let mapped = pr.translate_outbound(PacketProto::Udp, priv_a, ext1, t0, &rng);
        assert_eq!(
            pr.translate_inbound(PacketProto::Udp, ext1, mapped, t0),
            Some(priv_a)
        );
        assert_eq!(
            pr.translate_inbound(PacketProto::Udp, ext2, mapped, t0),
            None
        );

        // SymmetricSequential: distinct destinations get sequential ports.
        let mut ss = NatRouter::new(NatConfig::new(
            NatKind::SymmetricSequential,
            ip(203, 0, 113, 4),
        ));
        let m1 = ss.translate_outbound(PacketProto::Udp, priv_a, ext1, t0, &rng);
        let m2 = ss.translate_outbound(PacketProto::Udp, priv_a, ext2, t0, &rng);
        assert_eq!(m1.port(), 10_000);
        assert_eq!(m2.port(), 10_001);
        assert_eq!(
            ss.translate_inbound(PacketProto::Udp, ext1, m1, t0),
            Some(priv_a)
        );
        assert_eq!(ss.translate_inbound(PacketProto::Udp, ext2, m1, t0), None);
    }
}
