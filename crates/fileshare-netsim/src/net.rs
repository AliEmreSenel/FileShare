//! Deterministic packet-level network simulator (`SimNet`).
//!
//! Features:
//! - Seeded RNG ([`SimRng`]) and Tokio virtual time (`tokio::time::Instant`).
//! - Hosts with multiple interfaces, IPv4/IPv6 addresses, up/down state, MTU,
//!   and optional VPN encapsulation (overhead + extra latency/jitter).
//! - Asymmetric per-direction link impairments ([`LinkProfile`]).
//! - Shared NAT routers ([`NatRouter`]) supporting CGNAT chains, hairpinning,
//!   and timeouts, plus per-host [`FirewallPolicy`] (e.g. UDP blocking).
//! - Network partitions/healing, IP renumbering/handover, and packet-level MITM.

use crate::{
    link::{DirectionalState, LinkProfile},
    nat::{FirewallPolicy, NatConfig, NatRouter, PacketProto},
    rng::SimRng,
};
use bytes::Bytes;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    task::Waker,
    time::Duration,
};
use tokio::{
    sync::Notify,
    time::{sleep_until, Instant},
};

/// Opaque handle identifying a host in [`SimNet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostId(pub usize);

/// Opaque handle identifying a NAT router in [`SimNet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NatId(pub usize);

/// Opaque handle identifying a bound socket mailbox in [`SimNet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SocketId(pub u64);

/// VPN-like encapsulation overlay attached to an interface.
#[derive(Clone, Debug)]
pub struct VpnTunnel {
    /// Encapsulation header overhead added to packet size before MTU checks.
    pub overhead_bytes: usize,
    /// Additional propagation latency through the VPN concentrator.
    pub extra_latency: Duration,
    /// Additional random jitter added by the VPN hop.
    pub extra_jitter: Duration,
}

impl Default for VpnTunnel {
    fn default() -> Self {
        Self {
            overhead_bytes: 80,
            extra_latency: Duration::from_millis(35),
            extra_jitter: Duration::from_millis(10),
        }
    }
}

/// Network interface on a simulated host.
#[derive(Clone, Debug)]
pub struct SimInterface {
    pub name: String,
    pub ips: Vec<IpAddr>,
    pub up: bool,
    pub mtu: usize,
    pub vpn: Option<VpnTunnel>,
}

impl SimInterface {
    pub fn new(name: impl Into<String>, ips: Vec<IpAddr>) -> Self {
        Self {
            name: name.into(),
            ips,
            up: true,
            mtu: 1500,
            vpn: None,
        }
    }
}

/// Packet-level man-in-the-middle fault configuration for a host pair.
#[derive(Clone, Debug, Default)]
pub struct PacketMitmConfig {
    pub drop_prob: f64,
    pub replay_prob: f64,
    pub flip_prob: f64,
    pub inject_prob: f64,
    pub reorder_prob: f64,
    pub reorder_delay: Duration,
    pub max_captured: usize,
}

#[derive(Clone, Debug)]
struct CapturedPacket {
    dst_host: HostId,
    proto: PacketProto,
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    payload: Bytes,
}

#[derive(Clone, Debug, Default)]
struct PacketMitmState {
    cfg: PacketMitmConfig,
    captured: VecDeque<CapturedPacket>,
}

/// A received datagram / segment delivered to a socket mailbox.
#[derive(Clone, Debug)]
pub struct InboundPacket {
    pub src: SocketAddr,
    pub dst_ip: IpAddr,
    pub payload: Bytes,
}

/// Aggregate packet and byte counters recorded by [`SimNet`].
#[derive(Clone, Debug, Default)]
pub struct NetStats {
    pub packets_sent: u64,
    pub packets_delivered: u64,
    pub packets_dropped_loss: u64,
    pub packets_dropped_mtu: u64,
    pub packets_dropped_down: u64,
    pub packets_dropped_partition: u64,
    pub packets_dropped_firewall: u64,
    pub packets_dropped_nat: u64,
    pub packets_dropped_queue: u64,
    pub packets_dropped_mitm: u64,
    pub packets_corrupted: u64,
    pub packets_truncated: u64,
    pub packets_duplicated: u64,
    pub packets_reordered: u64,
    pub packets_replayed: u64,
    pub packets_injected: u64,
    pub bytes_sent: u64,
    pub bytes_delivered: u64,
}

struct HostState {
    #[allow(dead_code)]
    id: HostId,
    #[allow(dead_code)]
    name: String,
    interfaces: Vec<SimInterface>,
    /// Ordered from innermost (closest to host) to outermost (closest to internet).
    nat_chain: Vec<NatId>,
    firewall: FirewallPolicy,
    down: bool,
    /// Outbound UDP destinations seen when `stateful_udp_only` is enabled.
    stateful_udp_allowed: HashSet<SocketAddr>,
    next_ephemeral_port: u16,
}

#[derive(Debug)]
struct SocketMailbox {
    #[allow(dead_code)]
    id: SocketId,
    host: HostId,
    proto: PacketProto,
    local_addr: SocketAddr,
    queue: VecDeque<InboundPacket>,
    waker: Option<Waker>,
    closed: bool,
}

#[derive(Debug, Eq, PartialEq)]
struct ScheduledEvent {
    deliver_at: Instant,
    seq: u64,
    dst_host: HostId,
    proto: PacketProto,
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    payload: Bytes,
}

impl Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Min-heap by `(deliver_at, seq)`.
        Reverse((self.deliver_at, self.seq)).cmp(&Reverse((other.deliver_at, other.seq)))
    }
}

impl PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct SimNetInner {
    rng: SimRng,
    hosts: Vec<HostState>,
    host_by_name: HashMap<String, HostId>,
    nats: Vec<NatRouter>,
    /// Public IP of a NAT -> NatId.
    nat_by_public_ip: HashMap<IpAddr, NatId>,
    /// Interface IP -> HostId (note: in LAN/private ranges we check reachability).
    hosts_by_ip: HashMap<IpAddr, Vec<HostId>>,
    /// Host -> sockets bound on it.
    sockets: HashMap<SocketId, SocketMailbox>,
    sockets_by_host: HashMap<HostId, Vec<SocketId>>,
    next_socket_id: u64,
    /// Per-direction link profiles `(src, dst)`.
    links: HashMap<(HostId, HostId), DirectionalState>,
    default_profile: LinkProfile,
    /// Directed partitions `(src, dst)` — usually added symmetrically.
    partitions: HashSet<(HostId, HostId)>,
    /// Packet MITM states keyed by `(src, dst)`.
    mitm_links: HashMap<(HostId, HostId), PacketMitmState>,
    /// Global event heap for scheduled packet deliveries.
    heap: BinaryHeap<ScheduledEvent>,
    next_seq: u64,
    driver_started: bool,
    stats: NetStats,
}

/// Deterministic, in-process packet network simulator.
#[derive(Clone)]
pub struct SimNet {
    inner: Arc<Mutex<SimNetInner>>,
    notify: Arc<Notify>,
}

impl std::fmt::Debug for SimNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimNet")
            .field("seed", &self.seed())
            .finish()
    }
}

impl SimNet {
    /// Create a new simulated network driven by `seed`.
    pub fn new(seed: u64) -> Self {
        let inner = SimNetInner {
            rng: SimRng::new(seed),
            hosts: Vec::new(),
            host_by_name: HashMap::new(),
            nats: Vec::new(),
            nat_by_public_ip: HashMap::new(),
            hosts_by_ip: HashMap::new(),
            sockets: HashMap::new(),
            sockets_by_host: HashMap::new(),
            next_socket_id: 1,
            links: HashMap::new(),
            default_profile: LinkProfile::default(),
            partitions: HashSet::new(),
            mitm_links: HashMap::new(),
            heap: BinaryHeap::new(),
            next_seq: 1,
            driver_started: false,
            stats: NetStats::default(),
        };
        let net = Self {
            inner: Arc::new(Mutex::new(inner)),
            notify: Arc::new(Notify::new()),
        };
        net.ensure_driver();
        net
    }

    /// Seed used for this simulation.
    pub fn seed(&self) -> u64 {
        self.inner.lock().unwrap().rng.seed()
    }

    /// Access a child RNG forked deterministically from the network's RNG.
    pub fn fork_rng(&self) -> SimRng {
        self.inner.lock().unwrap().rng.fork()
    }

    /// Snapshot current network counters.
    pub fn stats(&self) -> NetStats {
        self.inner.lock().unwrap().stats.clone()
    }

    fn ensure_driver(&self) {
        let should_start = {
            let mut g = self.inner.lock().unwrap();
            if g.driver_started {
                false
            } else if tokio::runtime::Handle::try_current().is_ok() {
                g.driver_started = true;
                true
            } else {
                false
            }
        };
        if should_start {
            let inner = self.inner.clone();
            let notify = self.notify.clone();
            tokio::spawn(async move {
                driver_loop(inner, notify).await;
            });
        }
    }

    /// Set the default link profile for host pairs without an explicit override.
    pub fn set_default_profile(&self, profile: LinkProfile) {
        let mut g = self.inner.lock().unwrap();
        g.default_profile = profile.clone();
        for link in g.links.values_mut() {
            link.set_profile(profile.clone());
        }
    }

    /// Create a NAT router in the network.
    pub fn add_nat(&self, cfg: NatConfig) -> NatId {
        let mut g = self.inner.lock().unwrap();
        let id = NatId(g.nats.len());
        let pub_ip = cfg.public_ip;
        g.nats.push(NatRouter::new(cfg));
        g.nat_by_public_ip.insert(pub_ip, id);
        id
    }

    /// Inspect live mapping count of a NAT router.
    pub fn nat_mapping_count(&self, nat: NatId) -> usize {
        let g = self.inner.lock().unwrap();
        g.nats[nat.0].mapping_count(Instant::now())
    }

    /// Look up the mapped public address for an existing NAT mapping.
    pub fn nat_mapped_addr(
        &self,
        nat: NatId,
        proto: PacketProto,
        priv_addr: SocketAddr,
        remote: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        let mut g = self.inner.lock().unwrap();
        g.nats[nat.0].mapped_addr(proto, priv_addr, remote, Instant::now())
    }

    /// Add a host with a single interface `eth0` bound to `ip`.
    pub fn add_host(&self, name: impl Into<String>, ip: IpAddr) -> HostId {
        self.add_host_with_interfaces(name, vec![SimInterface::new("eth0", vec![ip])])
    }

    /// Add a host with multiple interfaces / IPs.
    pub fn add_host_with_interfaces(
        &self,
        name: impl Into<String>,
        interfaces: Vec<SimInterface>,
    ) -> HostId {
        let mut g = self.inner.lock().unwrap();
        let name = name.into();
        let id = HostId(g.hosts.len());
        for iface in &interfaces {
            for &ip in &iface.ips {
                g.hosts_by_ip.entry(ip).or_default().push(id);
            }
        }
        g.hosts.push(HostState {
            id,
            name: name.clone(),
            interfaces,
            nat_chain: Vec::new(),
            firewall: FirewallPolicy::default(),
            down: false,
            stateful_udp_allowed: HashSet::new(),
            next_ephemeral_port: 32768,
        });
        g.host_by_name.insert(name, id);
        id
    }

    /// Attach a NAT chain (from innermost to outermost, e.g. `[home_nat, cgnat]`) to a host.
    pub fn set_nat_chain(&self, host: HostId, chain: Vec<NatId>) {
        self.inner.lock().unwrap().hosts[host.0].nat_chain = chain;
    }

    /// Configure a host's firewall policy.
    pub fn set_firewall(&self, host: HostId, policy: FirewallPolicy) {
        self.inner.lock().unwrap().hosts[host.0].firewall = policy;
    }

    /// Crash or power off/on an entire host (drops all traffic to/from host).
    pub fn set_host_down(&self, host: HostId, down: bool) {
        self.inner.lock().unwrap().hosts[host.0].down = down;
    }

    /// Add or update an interface on an existing host.
    pub fn add_interface(&self, host: HostId, iface: SimInterface) {
        let mut g = self.inner.lock().unwrap();
        for &ip in &iface.ips {
            let list = g.hosts_by_ip.entry(ip).or_default();
            if !list.contains(&host) {
                list.push(host);
            }
        }
        let h = &mut g.hosts[host.0];
        if let Some(existing) = h.interfaces.iter_mut().find(|i| i.name == iface.name) {
            *existing = iface;
        } else {
            h.interfaces.push(iface);
        }
    }

    /// Bring a named interface up or down.
    pub fn set_interface_up(&self, host: HostId, iface_name: &str, up: bool) {
        let mut g = self.inner.lock().unwrap();
        if let Some(iface) = g.hosts[host.0]
            .interfaces
            .iter_mut()
            .find(|i| i.name == iface_name)
        {
            iface.up = up;
        }
    }

    /// Set MTU on a named interface.
    pub fn set_interface_mtu(&self, host: HostId, iface_name: &str, mtu: usize) {
        let mut g = self.inner.lock().unwrap();
        if let Some(iface) = g.hosts[host.0]
            .interfaces
            .iter_mut()
            .find(|i| i.name == iface_name)
        {
            iface.mtu = mtu;
        }
    }

    /// Attach or remove a VPN tunnel on a named interface.
    pub fn set_interface_vpn(&self, host: HostId, iface_name: &str, vpn: Option<VpnTunnel>) {
        let mut g = self.inner.lock().unwrap();
        if let Some(iface) = g.hosts[host.0]
            .interfaces
            .iter_mut()
            .find(|i| i.name == iface_name)
        {
            iface.vpn = vpn;
        }
    }

    /// Renumber an interface (e.g. Wi-Fi -> cellular IP handover).
    pub fn renumber_interface(&self, host: HostId, iface_name: &str, new_ips: Vec<IpAddr>) {
        let mut g = self.inner.lock().unwrap();
        let old_ips = g.hosts[host.0]
            .interfaces
            .iter()
            .find(|i| i.name == iface_name)
            .map(|i| i.ips.clone())
            .unwrap_or_default();
        for old in old_ips {
            if let Some(list) = g.hosts_by_ip.get_mut(&old) {
                list.retain(|h| *h != host);
                if list.is_empty() {
                    g.hosts_by_ip.remove(&old);
                }
            }
        }
        for &ip in &new_ips {
            let list = g.hosts_by_ip.entry(ip).or_default();
            if !list.contains(&host) {
                list.push(host);
            }
        }
        if let Some(iface) = g.hosts[host.0]
            .interfaces
            .iter_mut()
            .find(|i| i.name == iface_name)
        {
            iface.ips = new_ips;
        }
    }

    /// Return all currently active (`up`) IP addresses for a host.
    pub fn host_ips(&self, host: HostId) -> Vec<IpAddr> {
        let g = self.inner.lock().unwrap();
        g.hosts[host.0]
            .interfaces
            .iter()
            .filter(|i| i.up)
            .flat_map(|i| i.ips.iter().copied())
            .collect()
    }

    /// Return host's NAT public IP (outermost NAT if behind NAT, else primary interface IP).
    pub fn public_ip(&self, host: HostId) -> Option<IpAddr> {
        let g = self.inner.lock().unwrap();
        let h = &g.hosts[host.0];
        if let Some(&outer) = h.nat_chain.last() {
            Some(g.nats[outer.0].cfg.public_ip)
        } else {
            h.interfaces
                .iter()
                .find(|i| i.up)
                .and_then(|i| i.ips.first().copied())
        }
    }

    /// Set a unidirectional link profile from `src` to `dst`.
    pub fn set_link_profile(&self, src: HostId, dst: HostId, profile: LinkProfile) {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        g.links
            .entry((src, dst))
            .and_modify(|s| s.set_profile(profile.clone()))
            .or_insert_with(|| DirectionalState::new(profile, now));
    }

    /// Set symmetric link profiles between `a` and `b`.
    pub fn set_symmetric_link(&self, a: HostId, b: HostId, profile: LinkProfile) {
        self.set_link_profile(a, b, profile.clone());
        self.set_link_profile(b, a, profile);
    }

    /// Set asymmetric link profiles (`a -> b` and `b -> a`).
    pub fn set_asymmetric_link(
        &self,
        a: HostId,
        b: HostId,
        a_to_b: LinkProfile,
        b_to_a: LinkProfile,
    ) {
        self.set_link_profile(a, b, a_to_b);
        self.set_link_profile(b, a, b_to_a);
    }

    /// Partition `a` and `b` symmetrically (drops all traffic between them).
    pub fn partition(&self, a: HostId, b: HostId) {
        let mut g = self.inner.lock().unwrap();
        g.partitions.insert((a, b));
        g.partitions.insert((b, a));
    }

    /// Partition two groups of hosts from each other symmetrically.
    pub fn partition_groups(&self, group_a: &[HostId], group_b: &[HostId]) {
        let mut g = self.inner.lock().unwrap();
        for &a in group_a {
            for &b in group_b {
                g.partitions.insert((a, b));
                g.partitions.insert((b, a));
            }
        }
    }

    /// Heal partition between `a` and `b`.
    pub fn heal(&self, a: HostId, b: HostId) {
        let mut g = self.inner.lock().unwrap();
        g.partitions.remove(&(a, b));
        g.partitions.remove(&(b, a));
    }

    /// Heal all active partitions across the network.
    pub fn heal_all(&self) {
        self.inner.lock().unwrap().partitions.clear();
    }

    /// Install or update a packet-level MITM policy on `src -> dst` (or symmetric).
    pub fn set_packet_mitm(&self, src: HostId, dst: HostId, cfg: Option<PacketMitmConfig>) {
        let mut g = self.inner.lock().unwrap();
        match cfg {
            Some(c) => {
                g.mitm_links.insert(
                    (src, dst),
                    PacketMitmState {
                        cfg: c,
                        captured: VecDeque::new(),
                    },
                );
            }
            None => {
                g.mitm_links.remove(&(src, dst));
            }
        }
    }

    /// Bind a socket mailbox on `host` for `proto` at `bind_addr` (port 0 allocates ephemeral).
    pub(crate) fn bind_socket(
        &self,
        host: HostId,
        proto: PacketProto,
        bind_addr: SocketAddr,
    ) -> std::io::Result<(SocketId, SocketAddr)> {
        self.ensure_driver();
        let mut g = self.inner.lock().unwrap();
        let port = if bind_addr.port() == 0 {
            allocate_host_port(&mut g, host, proto)?
        } else {
            let port = bind_addr.port();
            // Reject duplicate exact binds on the same host/proto.
            if let Some(ids) = g.sockets_by_host.get(&host) {
                for sid in ids {
                    if let Some(mb) = g.sockets.get(sid) {
                        if !mb.closed && mb.proto == proto && mb.local_addr == bind_addr {
                            return Err(std::io::Error::from(std::io::ErrorKind::AddrInUse));
                        }
                    }
                }
            }
            port
        };
        let actual = SocketAddr::new(bind_addr.ip(), port);
        let id = SocketId(g.next_socket_id);
        g.next_socket_id += 1;
        g.sockets.insert(
            id,
            SocketMailbox {
                id,
                host,
                proto,
                local_addr: actual,
                queue: VecDeque::new(),
                waker: None,
                closed: false,
            },
        );
        g.sockets_by_host.entry(host).or_default().push(id);
        Ok((id, actual))
    }

    pub(crate) fn close_socket(&self, id: SocketId) {
        let mut g = self.inner.lock().unwrap();
        if let Some(mut mb) = g.sockets.remove(&id) {
            mb.closed = true;
            if let Some(w) = mb.waker.take() {
                w.wake();
            }
            if let Some(list) = g.sockets_by_host.get_mut(&mb.host) {
                list.retain(|x| *x != id);
            }
        }
    }

    pub(crate) fn socket_local_addr(&self, id: SocketId) -> std::io::Result<SocketAddr> {
        let g = self.inner.lock().unwrap();
        g.sockets
            .get(&id)
            .map(|mb| mb.local_addr)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotConnected))
    }

    pub(crate) fn poll_recv_packet(
        &self,
        id: SocketId,
        waker: &Waker,
    ) -> std::task::Poll<std::io::Result<InboundPacket>> {
        let mut g = self.inner.lock().unwrap();
        let Some(mb) = g.sockets.get_mut(&id) else {
            return std::task::Poll::Ready(Err(std::io::Error::from(
                std::io::ErrorKind::BrokenPipe,
            )));
        };
        if mb.closed {
            return std::task::Poll::Ready(Err(std::io::Error::from(
                std::io::ErrorKind::BrokenPipe,
            )));
        }
        if let Some(pkt) = mb.queue.pop_front() {
            return std::task::Poll::Ready(Ok(pkt));
        }
        mb.waker = Some(waker.clone());
        std::task::Poll::Pending
    }

    /// Perform a simulated STUN binding probe from `host` via `src_addr` to `server`
    /// to discover the host's external NAT-mapped address.
    pub fn stun_probe(
        &self,
        host: HostId,
        proto: PacketProto,
        src_addr: SocketAddr,
        server: SocketAddr,
    ) -> Option<SocketAddr> {
        let mut g = self.inner.lock().unwrap();
        let now = Instant::now();
        let resolved_src = resolve_egress_src(&g.hosts[host.0], src_addr, server.ip())?;
        let nat_chain = g.hosts[host.0].nat_chain.clone();
        let rng = g.rng.clone();
        let mut addr = resolved_src;
        for nat_id in nat_chain {
            addr = g.nats[nat_id.0].translate_outbound(proto, addr, server, now, &rng);
        }
        Some(addr)
    }

    /// Send a packet from `socket_id` towards `dst_addr`.
    pub(crate) fn send_packet(
        &self,
        socket_id: SocketId,
        dst_addr: SocketAddr,
        payload: Bytes,
    ) -> std::io::Result<()> {
        self.ensure_driver();
        let wake_driver = {
            let mut g = self.inner.lock().unwrap();
            let Some(mb) = g.sockets.get(&socket_id) else {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            };
            if mb.closed {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
            }
            let src_host = mb.host;
            let proto = mb.proto;
            let local_addr = mb.local_addr;
            route_and_schedule(&mut g, src_host, proto, local_addr, dst_addr, payload)
        };
        if wake_driver {
            self.notify.notify_one();
        }
        Ok(())
    }
}

fn allocate_host_port(
    g: &mut SimNetInner,
    host: HostId,
    proto: PacketProto,
) -> std::io::Result<u16> {
    let h = &mut g.hosts[host.0];
    let used: HashSet<u16> = g
        .sockets_by_host
        .get(&host)
        .into_iter()
        .flatten()
        .filter_map(|sid| g.sockets.get(sid))
        .filter(|mb| !mb.closed && mb.proto == proto)
        .map(|mb| mb.local_addr.port())
        .collect();
    for _ in 0..27_000 {
        let p = h.next_ephemeral_port;
        h.next_ephemeral_port = if p >= 60_999 { 32_768 } else { p + 1 };
        if !used.contains(&p) {
            return Ok(p);
        }
    }
    Err(std::io::Error::from(std::io::ErrorKind::AddrInUse))
}

fn resolve_egress_src(host: &HostState, bound: SocketAddr, dst_ip: IpAddr) -> Option<SocketAddr> {
    if host.down {
        return None;
    }
    if bound.ip().is_unspecified() {
        let want_v4 = dst_ip.is_ipv4();
        let chosen = host
            .interfaces
            .iter()
            .filter(|i| i.up)
            .flat_map(|i| i.ips.iter().copied())
            .find(|ip| ip.is_ipv4() == want_v4)?;
        Some(SocketAddr::new(chosen, bound.port()))
    } else {
        let has_up_ip = host
            .interfaces
            .iter()
            .any(|i| i.up && i.ips.contains(&bound.ip()));
        if has_up_ip {
            Some(bound)
        } else {
            None
        }
    }
}

fn find_interface_for_ip(host: &HostState, ip: IpAddr) -> Option<&SimInterface> {
    host.interfaces.iter().find(|i| i.up && i.ips.contains(&ip))
}

fn route_and_schedule(
    g: &mut SimNetInner,
    src_host: HostId,
    proto: PacketProto,
    bound_src: SocketAddr,
    dst_addr: SocketAddr,
    payload: Bytes,
) -> bool {
    let now = Instant::now();
    let rng = g.rng.clone();
    g.stats.packets_sent += 1;
    g.stats.bytes_sent += payload.len() as u64;

    // 1. Source host & egress interface checks.
    let Some(priv_src) = resolve_egress_src(&g.hosts[src_host.0], bound_src, dst_addr.ip()) else {
        g.stats.packets_dropped_down += 1;
        return false;
    };

    // Source firewall check.
    {
        let h = &mut g.hosts[src_host.0];
        if (proto == PacketProto::Udp && h.firewall.block_all_udp)
            || (proto == PacketProto::Tcp && h.firewall.block_all_tcp)
        {
            g.stats.packets_dropped_firewall += 1;
            return false;
        }
        if proto == PacketProto::Udp && h.firewall.stateful_udp_only {
            h.stateful_udp_allowed.insert(dst_addr);
        }
    }

    // Egress interface MTU + VPN encapsulation delay/overhead.
    let mut extra_delay = Duration::ZERO;
    let mut wire_len = payload.len();
    if let Some(iface) = find_interface_for_ip(&g.hosts[src_host.0], priv_src.ip()) {
        let overhead = iface.vpn.as_ref().map_or(0, |v| v.overhead_bytes);
        if wire_len + overhead > iface.mtu {
            g.stats.packets_dropped_mtu += 1;
            return false;
        }
        wire_len += overhead;
        if let Some(vpn) = &iface.vpn {
            extra_delay += vpn.extra_latency + rng.gen_duration(vpn.extra_jitter);
        }
    }

    // 2. Determine whether destination is on same LAN / loopback or traverses NATs.
    let src_nat_chain = g.hosts[src_host.0].nat_chain.clone();
    let mut wire_src = priv_src;
    let mut resolved_dst_host: Option<HostId> = None;
    let mut resolved_dst_addr: SocketAddr = dst_addr;
    let mut hairpinned = false;

    // Loopback on same host?
    if find_interface_for_ip(&g.hosts[src_host.0], dst_addr.ip()).is_some() {
        resolved_dst_host = Some(src_host);
        resolved_dst_addr = dst_addr;
    } else if let Some(lan_host) = find_lan_peer(g, src_host, dst_addr.ip()) {
        // Direct LAN reachability (same innermost NAT or both public).
        resolved_dst_host = Some(lan_host);
        resolved_dst_addr = dst_addr;
    } else {
        // Outbound NAT traversal through src_nat_chain (with hairpinning check at each NAT).
        for (layer_idx, &nat_id) in src_nat_chain.iter().enumerate() {
            let mapped = g.nats[nat_id.0].translate_outbound(proto, wire_src, dst_addr, now, &rng);
            wire_src = mapped;
            if dst_addr.ip() == g.nats[nat_id.0].cfg.public_ip {
                if !g.nats[nat_id.0].cfg.hairpinning {
                    g.stats.packets_dropped_nat += 1;
                    return false;
                }
                let Some(inner_dst) =
                    g.nats[nat_id.0].translate_inbound(proto, wire_src, dst_addr, now)
                else {
                    g.stats.packets_dropped_nat += 1;
                    return false;
                };
                // Unwind inner NAT layers below `nat_id` if CGNAT hairpin.
                let Some((h, final_dst)) =
                    resolve_below_nat(g, layer_idx, nat_id, proto, wire_src, inner_dst, now)
                else {
                    g.stats.packets_dropped_nat += 1;
                    return false;
                };
                resolved_dst_host = Some(h);
                resolved_dst_addr = final_dst;
                hairpinned = true;
                break;
            }
        }
    }

    // 3. If not resolved via LAN/hairpin, route across the public internet.
    if resolved_dst_host.is_none() {
        if let Some(&target_nat) = g.nat_by_public_ip.get(&dst_addr.ip()) {
            let Some((h, final_dst)) =
                traverse_inbound_nat_tree(g, target_nat, proto, wire_src, dst_addr, now)
            else {
                g.stats.packets_dropped_nat += 1;
                return false;
            };
            resolved_dst_host = Some(h);
            resolved_dst_addr = final_dst;
        } else if let Some(candidates) = g.hosts_by_ip.get(&dst_addr.ip()) {
            // Public host without NAT.
            let found = candidates.iter().copied().find(|&hid| {
                g.hosts[hid.0].nat_chain.is_empty()
                    && !g.hosts[hid.0].down
                    && find_interface_for_ip(&g.hosts[hid.0], dst_addr.ip()).is_some()
            });
            resolved_dst_host = found;
            resolved_dst_addr = dst_addr;
        }
    }

    let Some(dst_host) = resolved_dst_host else {
        g.stats.packets_dropped_down += 1;
        return false;
    };

    // 4. Destination host up, partition, firewall, ingress interface/VPN checks.
    if g.hosts[dst_host.0].down {
        g.stats.packets_dropped_down += 1;
        return false;
    }
    if !hairpinned && src_host != dst_host && g.partitions.contains(&(src_host, dst_host)) {
        g.stats.packets_dropped_partition += 1;
        return false;
    }
    {
        let h = &g.hosts[dst_host.0];
        if (proto == PacketProto::Udp && h.firewall.block_all_udp)
            || (proto == PacketProto::Tcp && h.firewall.block_all_tcp)
            || (proto == PacketProto::Udp
                && h.firewall.stateful_udp_only
                && !h.stateful_udp_allowed.contains(&wire_src))
        {
            g.stats.packets_dropped_firewall += 1;
            return false;
        }
    }
    let Some(dst_iface) = find_interface_for_ip(&g.hosts[dst_host.0], resolved_dst_addr.ip())
    else {
        g.stats.packets_dropped_down += 1;
        return false;
    };
    let dst_overhead = dst_iface.vpn.as_ref().map_or(0, |v| v.overhead_bytes);
    if wire_len.max(payload.len() + dst_overhead) > dst_iface.mtu {
        g.stats.packets_dropped_mtu += 1;
        return false;
    }
    if let Some(vpn) = &dst_iface.vpn {
        extra_delay += vpn.extra_latency + rng.gen_duration(vpn.extra_jitter);
    }

    // 5. Link profile impairments (MTU, loss, pacing, corruption, truncation, jitter, reorder, dup).
    let default_prof = g.default_profile.clone();
    let link = g
        .links
        .entry((src_host, dst_host))
        .or_insert_with(|| DirectionalState::new(default_prof, now));

    // Check link MTU against payload + VPN overhead if any.
    let outcome = link.process(payload, now, &rng);
    if outcome.dropped_down {
        g.stats.packets_dropped_down += 1;
        return false;
    }
    if outcome.dropped_mtu {
        g.stats.packets_dropped_mtu += 1;
        return false;
    }
    if outcome.dropped_loss {
        g.stats.packets_dropped_loss += 1;
        return false;
    }
    if outcome.dropped_queue {
        g.stats.packets_dropped_queue += 1;
        return false;
    }
    if outcome.corrupted {
        g.stats.packets_corrupted += 1;
    }
    if outcome.truncated {
        g.stats.packets_truncated += 1;
    }
    if outcome.duplicated {
        g.stats.packets_duplicated += 1;
    }
    if outcome.reordered {
        g.stats.packets_reordered += 1;
    }

    // 6. Optional packet-level MITM hook + enqueue onto event heap.
    let prev_top = g.heap.peek().map(|e| e.deliver_at);
    for (mut deliver_at, mut data) in outcome.deliveries {
        deliver_at += extra_delay;

        let mut drop_mitm = false;
        let mut replay_pkt: Option<CapturedPacket> = None;
        let mut inject_pkt: Option<Bytes> = None;

        if let Some(mitm) = g.mitm_links.get_mut(&(src_host, dst_host)) {
            if mitm.cfg.drop_prob > 0.0 && rng.chance(mitm.cfg.drop_prob) {
                drop_mitm = true;
            }
            if !drop_mitm
                && mitm.cfg.flip_prob > 0.0
                && !data.is_empty()
                && rng.chance(mitm.cfg.flip_prob)
            {
                let mut buf = data.to_vec();
                rng.flip_bits(&mut buf, 2);
                data = Bytes::from(buf);
                g.stats.packets_corrupted += 1;
            }
            if !drop_mitm && mitm.cfg.reorder_prob > 0.0 && rng.chance(mitm.cfg.reorder_prob) {
                deliver_at += mitm.cfg.reorder_delay;
                g.stats.packets_reordered += 1;
            }
            if mitm.cfg.max_captured > 0 {
                if mitm.captured.len() >= mitm.cfg.max_captured {
                    mitm.captured.pop_front();
                }
                mitm.captured.push_back(CapturedPacket {
                    dst_host,
                    proto,
                    src_addr: wire_src,
                    dst_addr: resolved_dst_addr,
                    payload: data.clone(),
                });
            }
            if mitm.cfg.replay_prob > 0.0
                && !mitm.captured.is_empty()
                && rng.chance(mitm.cfg.replay_prob)
            {
                let idx = rng.choose_index(mitm.captured.len());
                replay_pkt = mitm.captured.get(idx).cloned();
            }
            if mitm.cfg.inject_prob > 0.0 && rng.chance(mitm.cfg.inject_prob) {
                let len = rng.gen_range_usize(16, 256);
                inject_pkt = Some(Bytes::from(rng.random_bytes(len)));
            }
        }

        if drop_mitm {
            g.stats.packets_dropped_mitm += 1;
        } else {
            let seq = g.next_seq;
            g.next_seq += 1;
            g.heap.push(ScheduledEvent {
                deliver_at,
                seq,
                dst_host,
                proto,
                src_addr: wire_src,
                dst_addr: resolved_dst_addr,
                payload: data,
            });
        }

        if let Some(rp) = replay_pkt {
            let seq = g.next_seq;
            g.next_seq += 1;
            g.stats.packets_replayed += 1;
            g.heap.push(ScheduledEvent {
                deliver_at: deliver_at + Duration::from_millis(5),
                seq,
                dst_host: rp.dst_host,
                proto: rp.proto,
                src_addr: rp.src_addr,
                dst_addr: rp.dst_addr,
                payload: rp.payload,
            });
        }

        if let Some(inj) = inject_pkt {
            let seq = g.next_seq;
            g.next_seq += 1;
            g.stats.packets_injected += 1;
            g.heap.push(ScheduledEvent {
                deliver_at: deliver_at + Duration::from_millis(2),
                seq,
                dst_host,
                proto,
                src_addr: wire_src,
                dst_addr: resolved_dst_addr,
                payload: inj,
            });
        }
    }

    let new_top = g.heap.peek().map(|e| e.deliver_at);
    new_top.is_some() && prev_top.is_none_or(|p| new_top.unwrap() < p)
}

fn find_lan_peer(g: &SimNetInner, src_host: HostId, dst_ip: IpAddr) -> Option<HostId> {
    let src_chain = &g.hosts[src_host.0].nat_chain;
    let candidates = g.hosts_by_ip.get(&dst_ip)?;
    for &hid in candidates {
        if g.hosts[hid.0].down || find_interface_for_ip(&g.hosts[hid.0], dst_ip).is_none() {
            continue;
        }
        let dst_chain = &g.hosts[hid.0].nat_chain;
        if dst_chain.is_empty() && src_chain.is_empty() {
            return Some(hid);
        }
        if !src_chain.is_empty() && src_chain.first() == dst_chain.first() {
            return Some(hid);
        }
    }
    None
}

fn traverse_inbound_nat_tree(
    g: &mut SimNetInner,
    outer_nat: NatId,
    proto: PacketProto,
    remote_src: SocketAddr,
    pub_dst: SocketAddr,
    now: Instant,
) -> Option<(HostId, SocketAddr)> {
    let inner_dst = g.nats[outer_nat.0].translate_inbound(proto, remote_src, pub_dst, now)?;
    // Is `inner_dst.ip()` another inner NAT (CGNAT -> HomeNAT)?
    if let Some(&inner_nat) = g.nat_by_public_ip.get(&inner_dst.ip()) {
        if inner_nat != outer_nat {
            return traverse_inbound_nat_tree(g, inner_nat, proto, remote_src, inner_dst, now);
        }
    }
    // Otherwise `inner_dst.ip()` is a host interface whose outermost (or matching) NAT is `outer_nat`.
    let candidates = g.hosts_by_ip.get(&inner_dst.ip())?;
    for &hid in candidates {
        let h = &g.hosts[hid.0];
        if h.nat_chain.contains(&outer_nat) && find_interface_for_ip(h, inner_dst.ip()).is_some() {
            return Some((hid, inner_dst));
        }
    }
    None
}

fn resolve_below_nat(
    g: &mut SimNetInner,
    _nat_idx: usize,
    hairpin_nat: NatId,
    proto: PacketProto,
    wire_src: SocketAddr,
    inner_dst: SocketAddr,
    now: Instant,
) -> Option<(HostId, SocketAddr)> {
    if let Some(&inner_nat) = g.nat_by_public_ip.get(&inner_dst.ip()) {
        if inner_nat != hairpin_nat {
            return traverse_inbound_nat_tree(g, inner_nat, proto, wire_src, inner_dst, now);
        }
    }
    let candidates = g.hosts_by_ip.get(&inner_dst.ip())?;
    for &hid in candidates {
        let h = &g.hosts[hid.0];
        if h.nat_chain.contains(&hairpin_nat) && find_interface_for_ip(h, inner_dst.ip()).is_some()
        {
            return Some((hid, inner_dst));
        }
    }
    None
}

fn deliver_to_socket(g: &mut SimNetInner, ev: ScheduledEvent) {
    let Some(ids) = g.sockets_by_host.get(&ev.dst_host) else {
        return;
    };
    let mut target: Option<SocketId> = None;
    let mut wildcard: Option<SocketId> = None;
    for &sid in ids {
        let Some(mb) = g.sockets.get(&sid) else {
            continue;
        };
        if mb.closed || mb.proto != ev.proto || mb.local_addr.port() != ev.dst_addr.port() {
            continue;
        }
        if mb.local_addr.ip() == ev.dst_addr.ip() {
            target = Some(sid);
            break;
        }
        if mb.local_addr.ip().is_unspecified() {
            let matches_family = matches!(
                (mb.local_addr.ip(), ev.dst_addr.ip()),
                (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), _)
            );
            if matches_family {
                wildcard = Some(sid);
            }
        }
    }
    let Some(sid) = target.or(wildcard) else {
        return;
    };
    let Some(mb) = g.sockets.get_mut(&sid) else {
        return;
    };
    g.stats.packets_delivered += 1;
    g.stats.bytes_delivered += ev.payload.len() as u64;
    mb.queue.push_back(InboundPacket {
        src: ev.src_addr,
        dst_ip: ev.dst_addr.ip(),
        payload: ev.payload,
    });
    if let Some(w) = mb.waker.take() {
        w.wake();
    }
}

async fn driver_loop(inner: Arc<Mutex<SimNetInner>>, notify: Arc<Notify>) {
    loop {
        let next_at = {
            let mut g = inner.lock().unwrap();
            let now = Instant::now();
            while let Some(top) = g.heap.peek() {
                if top.deliver_at <= now {
                    let ev = g.heap.pop().unwrap();
                    deliver_to_socket(&mut g, ev);
                } else {
                    break;
                }
            }
            g.heap.peek().map(|e| e.deliver_at)
        };

        match next_at {
            Some(at) => {
                tokio::select! {
                    _ = sleep_until(at) => {}
                    _ = notify.notified() => {}
                }
            }
            None => {
                notify.notified().await;
            }
        }
    }
}

/// Convenience helper to construct a standard IPv4 address.
pub fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

/// Convenience helper to construct a standard IPv6 address.
pub fn v6(addr: Ipv6Addr) -> IpAddr {
    IpAddr::V6(addr)
}
