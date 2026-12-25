mod common;

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use fileshare_core::{transport::Transport, Identity};
use fileshare_nat::{
    datagram::{DatagramSocket, Received},
    stun::{codec::*, Filtering, Mapping, StunClient},
    IceConfig, IceTransport, QuicTransport,
};
use futures::future::join_all;
use quinn::udp::EcnCodepoint;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::timeout,
};

use common::MemorySignaling;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Nat {
    FullCone,
    Restricted,
    PortRestricted,
    AddressMapping,
    SequentialSymmetric,
    NonSequentialSymmetric,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
enum Key {
    Any,
    Address(IpAddr),
    Endpoint(SocketAddr),
}

impl Nat {
    fn key(self, target: SocketAddr) -> Key {
        match self {
            Self::FullCone | Self::Restricted | Self::PortRestricted => Key::Any,
            Self::AddressMapping => Key::Address(target.ip()),
            Self::SequentialSymmetric | Self::NonSequentialSymmetric => Key::Endpoint(target),
        }
    }

    fn accepts(self, sources: &HashSet<SocketAddr>, source: SocketAddr) -> bool {
        match self {
            Self::FullCone => true,
            Self::Restricted => sources.iter().any(|target| target.ip() == source.ip()),
            _ => sources.contains(&source),
        }
    }
}

struct Datagram {
    source: SocketAddr,
    body: Vec<u8>,
}

struct Lease {
    public_port: u16,
    destinations: HashSet<SocketAddr>,
}

struct Gateway {
    kind: Nat,
    public: IpAddr,
    mappings: HashMap<Key, Lease>,
    into_host: mpsc::Sender<Datagram>,
}

impl Gateway {
    fn send(&mut self, to: SocketAddr) -> SocketAddr {
        let n = self.mappings.len() as u16;
        let outside = if self.kind == Nat::NonSequentialSymmetric {
            40000 + (u32::from(n) * 997 % 20000) as u16
        } else {
            40000 + n
        };
        let mapping = self.mappings.entry(self.kind.key(to)).or_insert(Lease {
            public_port: outside,
            destinations: HashSet::new(),
        });
        mapping.destinations.insert(to);
        SocketAddr::new(self.public, mapping.public_port)
    }

    fn receive(&self, source: SocketAddr, dest: SocketAddr, body: &[u8]) {
        if self.mappings.values().any(|mapping| {
            mapping.public_port == dest.port() && self.kind.accepts(&mapping.destinations, source)
        }) {
            let _ = self.into_host.try_send(Datagram {
                source,
                body: body.to_vec(),
            });
        }
    }
}

#[derive(Default)]
struct Network(Mutex<HashMap<IpAddr, Gateway>>);

struct NatSocket {
    local: SocketAddr,
    public: IpAddr,
    network: Arc<Network>,
    inbound: tokio::sync::Mutex<mpsc::Receiver<Datagram>>,
}

impl Network {
    fn attach(self: &Arc<Self>, n: u8, kind: Nat) -> Arc<NatSocket> {
        let local = SocketAddr::from(([10, 23, n, 2], 5000));
        let public = IpAddr::from([11, 0, 0, n]);
        let (into_host, rx) = mpsc::channel(256);
        self.0.lock().unwrap().insert(
            public,
            Gateway {
                kind,
                public,
                mappings: HashMap::new(),
                into_host,
            },
        );
        Arc::new(NatSocket {
            local,
            public,
            network: self.clone(),
            inbound: tokio::sync::Mutex::new(rx),
        })
    }
}

#[async_trait]
impl DatagramSocket for NatSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<Received> {
        let packet = self
            .inbound
            .lock()
            .await
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?;
        let len = packet.body.len();
        buffer[..len].copy_from_slice(&packet.body);
        Ok(Received {
            source: packet.source,
            destination_ip: Some(self.local.ip()),
            len,
            ecn: None,
        })
    }

    async fn send_to(
        &self,
        data: &[u8],
        target: SocketAddr,
        _: Option<IpAddr>,
        _: Option<EcnCodepoint>,
    ) -> io::Result<()> {
        let mut network = self.network.0.lock().unwrap();
        let outside = network.get_mut(&self.public).unwrap().send(target);
        if let Some((origin, response)) = stun_datagram(target, outside, data) {
            network
                .get(&self.public)
                .unwrap()
                .receive(origin, outside, &response);
        } else if let Some(remote) = network.get(&target.ip()) {
            remote.receive(outside, target, data);
        }
        Ok(())
    }
}

fn stun_servers() -> [SocketAddr; 3] {
    [
        SocketAddr::from(([192, 0, 2, 1], 3478)),
        SocketAddr::from(([192, 0, 2, 2], 3478)),
        SocketAddr::from(([192, 0, 2, 3], 3478)),
    ]
}

fn stun_datagram(
    server: SocketAddr,
    mapped: SocketAddr,
    bytes: &[u8],
) -> Option<(SocketAddr, Vec<u8>)> {
    let [primary, alternate, third] = stun_servers();
    let supported = [primary.ip(), alternate.ip(), third.ip()];
    if !supported.contains(&server.ip()) || ![3478, 3479].contains(&server.port()) {
        return None;
    }
    let request = Message::parse(bytes).ok()?;
    if request.class != Class::Request || request.method != BINDING {
        return None;
    }
    let other_ip = if server.ip() == primary.ip() {
        alternate.ip()
    } else {
        primary.ip()
    };
    let other_port = if server.port() == 3478 { 3479 } else { 3478 };
    let change = request.number(CHANGE_REQUEST).unwrap_or_default();
    let ip = if change & 4 != 0 {
        other_ip
    } else {
        server.ip()
    };
    let port = if change & 2 != 0 {
        other_port
    } else {
        server.port()
    };
    let origin = SocketAddr::new(ip, port);
    let mut reply = Builder::new(Class::Success, BINDING, request.transaction).ok()?;
    reply.address(XOR_MAPPED_ADDRESS, mapped).ok()?;
    reply.address(RESPONSE_ORIGIN, origin).ok()?;
    reply
        .address(OTHER_ADDRESS, SocketAddr::new(other_ip, other_port))
        .ok()?;
    Some((origin, reply.finish(true).ok()?))
}

#[tokio::test]
async fn classifies_mapping_and_filtering_with_alternate_origins() {
    let cases = [
        (
            Nat::FullCone,
            Mapping::EndpointIndependent,
            Filtering::EndpointIndependent,
        ),
        (
            Nat::Restricted,
            Mapping::EndpointIndependent,
            Filtering::AddressDependent,
        ),
        (
            Nat::PortRestricted,
            Mapping::EndpointIndependent,
            Filtering::AddressAndPortDependent,
        ),
        (
            Nat::AddressMapping,
            Mapping::AddressDependent,
            Filtering::AddressAndPortDependent,
        ),
        (
            Nat::SequentialSymmetric,
            Mapping::AddressAndPortDependent,
            Filtering::AddressAndPortDependent,
        ),
    ];
    join_all(cases.map(|(kind, mapping, filtering)| async move {
        let network = Arc::new(Network::default());
        let client = StunClient::from_socket(network.attach(1, kind));
        let nat = client.classify(&stun_servers()).await;
        assert_eq!(
            (nat.mapping, nat.filtering),
            (mapping, filtering),
            "{kind:?}"
        );
    }))
    .await;
}

async fn punch(left: Nat, right: Nat) -> bool {
    let network = Arc::new(Network::default());
    let signal = MemorySignaling::default();
    let client = |n, kind| {
        let quic = QuicTransport::from_socket(network.attach(n, kind)).unwrap();
        let id = Identity::generate().peer_id();
        IceTransport::new(
            quic,
            id,
            "nat.test",
            signal.endpoint(id),
            IceConfig {
                stun_servers: stun_servers().map(|s| s.to_string()).to_vec(),
                ..IceConfig::default()
            },
        )
        .unwrap()
    };
    let a = client(1, left);
    let b = client(2, right);
    let mut listener = b.listen().await.unwrap();
    let Ok(mut a_link) = a.dial(&b.address().unwrap()).await else {
        return false;
    };
    let mut b_link = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(!a_link.info.relayed && !b_link.info.relayed);
    a_link.io.write_all(b"ping").await.unwrap();
    let mut ping = [0; 4];
    timeout(Duration::from_secs(2), b_link.io.read_exact(&mut ping))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&ping, b"ping");
    true
}

#[tokio::test]
async fn direct_punch_matrix() {
    use Nat::*;
    let cases = [
        (FullCone, FullCone, true),
        (FullCone, Restricted, true),
        (Restricted, PortRestricted, true),
        (PortRestricted, PortRestricted, true),
        (SequentialSymmetric, FullCone, true),
        (NonSequentialSymmetric, FullCone, true),
        (FullCone, NonSequentialSymmetric, true),
        (PortRestricted, SequentialSymmetric, true),
        (SequentialSymmetric, PortRestricted, true),
        (SequentialSymmetric, SequentialSymmetric, true),
        (NonSequentialSymmetric, NonSequentialSymmetric, false),
    ];

    let results = join_all(cases.map(|(left, right, expected)| async move {
        (left, right, expected, punch(left, right).await)
    }))
    .await;
    for (left, right, expected, actual) in &results {
        eprintln!("{left:?} -> {right:?}: {actual}, expected {expected}");
    }
    for (left, right, expected, actual) in results {
        assert_eq!(actual, expected, "{left:?} -> {right:?}");
    }
}

/// A device that starts again, or whose network changes, tries again at once.
/// The other one is still busy with what it wanted before.
#[tokio::test]
async fn the_newest_offer_counts() {
    let network = Arc::new(Network::default());
    let signal = MemorySignaling::default();
    let client = |n| {
        let nat = Nat::NonSequentialSymmetric;
        let quic = QuicTransport::from_socket(network.attach(n, nat)).unwrap();
        let id = Identity::generate().peer_id();
        let config = IceConfig {
            stun_servers: stun_servers().map(|s| s.to_string()).to_vec(),
            ..IceConfig::default()
        };
        IceTransport::new(quic, id, "nat.test", signal.endpoint(id), config).unwrap()
    };
    let (a, b) = (client(1), client(2));
    let mut listener = b.listen().await.unwrap();
    let to = b.address().unwrap();
    // These two can't get through to each other, until their network is
    // another one.
    let first = timeout(Duration::from_millis(1500), a.dial(&to)).await;
    assert!(first.is_err(), "it's still trying");
    for gateway in network.0.lock().unwrap().values_mut() {
        gateway.kind = Nat::FullCone;
        gateway.mappings.clear();
    }
    let link = timeout(Duration::from_secs(3), a.dial(&to)).await;
    link.expect("it doesn't wait for the old one").unwrap();
    listener.accept().await.unwrap();
}

#[tokio::test]
async fn live_quic_link_survives_nat_port_rebinding() {
    let network = Arc::new(Network::default());
    let signal = MemorySignaling::default();
    let client = |n| {
        let quic = QuicTransport::from_socket(network.attach(n, Nat::FullCone)).unwrap();
        let id = Identity::generate().peer_id();
        IceTransport::new(
            quic,
            id,
            "nat.test",
            signal.endpoint(id),
            IceConfig {
                stun_servers: stun_servers().map(|s| s.to_string()).to_vec(),
                ..IceConfig::default()
            },
        )
        .unwrap()
    };
    let a = client(1);
    let b = client(2);
    let mut listener = b.listen().await.unwrap();
    let mut a_link = a.dial(&b.address().unwrap()).await.unwrap();
    let mut b_link = timeout(Duration::from_secs(2), listener.accept())
        .await
        .unwrap()
        .unwrap();

    // Change the NAT's public port without replacing the UDP socket or QUIC link.
    let key = IpAddr::from([11, 0, 0, 1]);
    network
        .0
        .lock()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .mappings
        .get_mut(&Key::Any)
        .unwrap()
        .public_port = 61000;

    timeout(Duration::from_secs(4), async {
        a_link.io.write_all(b"migration").await.unwrap();
        let mut buffer = [0; 9];
        b_link.io.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"migration");
        b_link.io.write_all(b"confirmed").await.unwrap();
        a_link.io.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"confirmed");
    })
    .await
    .expect("QUIC should migrate to the new NAT port");
}
