mod common;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use fileshare_core::{
    cdc::How,
    engine::{AcceptOptions, Event, Node, NodeBuilder, NodeConfig, SendOptions},
    store::Status,
    transport::{Address, Transport},
    Identity,
};
use fileshare_nat::{
    datagram::{DatagramSocket, NativeSocket, Received},
    turn::{self, Credentials, TurnConfig, TurnEndpoint},
    IceConfig, IceTransport, QuicTransport,
};
use quinn::udp::EcnCodepoint;
use tokio::time::{sleep, timeout};

use common::MemorySignaling;

async fn start(id: Identity, dir: &Path, transport: impl Transport) -> Node {
    let mut config = NodeConfig::new(dir.join("state"), dir.join("downloads"));
    config.cut = How::Each(4096);
    config.tick = Duration::from_millis(30);
    NodeBuilder::new(id, config)
        .transport(Arc::new(transport))
        .start()
        .await
        .unwrap()
}

async fn transfer(a: Node, b: Node, a_dir: &Path, b_dir: &Path, scheme: &str, relayed: bool) {
    let address = b
        .listen_addresses()
        .into_iter()
        .find(|addr| addr.scheme() == scheme)
        .unwrap();
    a.add_peer_address(b.peer_id(), address);
    let mut incoming = b.subscribe();
    let data: Vec<_> = (0..196_713).map(|i| (i % 251) as u8).collect();
    let source = a_dir.join("sample.bin");
    std::fs::write(&source, &data).unwrap();
    let id = a
        .send(b.peer_id(), vec![source], SendOptions::default())
        .await
        .unwrap();
    let offer = timeout(Duration::from_secs(12), async {
        loop {
            if let Event::OfferReceived { transfer } = incoming.recv().await.unwrap() {
                return transfer;
            }
        }
    })
    .await
    .expect("receiver should get authenticated offer");
    assert_eq!(offer.id, id);
    assert_eq!(offer.peer, a.peer_id());
    assert!(offer
        .paths
        .iter()
        .any(|path| path.transport == scheme && path.relayed == relayed));
    b.accept(id, AcceptOptions::default()).unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            if [a.transfer(&id), b.transfer(&id)]
                .into_iter()
                .all(|transfer| {
                    transfer.is_some_and(|transfer| transfer.status == Status::Completed)
                })
            {
                break;
            }
            sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "transfer did not complete: sender={:?}, receiver={:?}",
            a.transfer(&id),
            b.transfer(&id)
        )
    });
    assert_eq!(
        std::fs::read(b_dir.join("downloads/sample.bin")).unwrap(),
        data
    );
    a.shutdown();
    b.shutdown();
}

#[tokio::test]
async fn nodes_transfer_over_quic() {
    let bind = "127.0.0.1:0".parse().unwrap();
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let a = start(
        Identity::generate(),
        a_dir.path(),
        QuicTransport::bind(bind).unwrap(),
    )
    .await;
    let b = start(
        Identity::generate(),
        b_dir.path(),
        QuicTransport::bind(bind).unwrap(),
    )
    .await;
    transfer(a, b, a_dir.path(), b_dir.path(), "quic", false).await;
}

#[tokio::test]
async fn dual_stack_quic_uses_the_listener_socket_as_its_source() {
    let a = QuicTransport::bind("[::]:0".parse().unwrap()).unwrap();
    let b = QuicTransport::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut a_listener = a.listen().await.unwrap();
    let mut b_listener = b.listen().await.unwrap();
    let ipv4 = Address::new(format!("quic://{}", b.local_addr().unwrap())).unwrap();
    let _a_link = send_for_accept(&a, &ipv4).await;
    let from_a = timeout(Duration::from_secs(2), b_listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(remote_of(&from_a).port(), a.local_addr().unwrap().port());
    let ipv6 = Address::new(format!("quic://[::1]:{}", a.local_addr().unwrap().port())).unwrap();
    let v6_peer = QuicTransport::bind("[::1]:0".parse().unwrap()).unwrap();
    let _v6_link = send_for_accept(&v6_peer, &ipv6).await;
    let from_v6 = timeout(Duration::from_secs(2), a_listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(remote_of(&from_v6), v6_peer.local_addr().unwrap());
}

fn remote_of(link: &fileshare_core::transport::Link) -> SocketAddr {
    let remote = &link.info.remote;
    // Who has too many of them is told by this.
    assert!(Address::new(&**remote).unwrap().ip().is_some());
    remote.strip_prefix("quic://").unwrap().parse().unwrap()
}

async fn send_for_accept(
    transport: &QuicTransport,
    target: &Address,
) -> fileshare_core::transport::Link {
    use tokio::io::AsyncWriteExt;

    let mut link = transport.dial(target).await.unwrap();
    link.io.write_all(b"hello").await.unwrap();
    link
}

#[tokio::test]
async fn nodes_transfer_over_ice() {
    let bind = "127.0.0.1:0".parse().unwrap();
    ice_transfer(
        QuicTransport::bind(bind).unwrap(),
        QuicTransport::bind(bind).unwrap(),
        IceConfig::default(),
        false,
    )
    .await;
}

#[tokio::test]
async fn nodes_fall_back_to_turn_if_direct_udp_is_blocked() {
    let bind = "127.0.0.1:0".parse().unwrap();
    let control = Arc::new(NativeSocket::bind(bind).unwrap());
    let server = control.local_addr().unwrap();
    let credentials = Credentials {
        users: [("test-user".into(), "a test password".into())].into(),
        ..Credentials::default()
    };
    let mut config = TurnConfig::new("loopback-tests", credentials, server.ip());
    config.allow_private_peers = true;
    let turn_server = tokio::spawn(turn::serve(control, config));
    let mut endpoint = TurnEndpoint::new(server, "test-user", "a test password");
    endpoint.allow_private_peers = true;
    let config = IceConfig {
        turn_servers: vec![endpoint],
        ..IceConfig::default()
    };
    let peer = || {
        QuicTransport::from_socket(Arc::new(TurnOnly {
            socket: NativeSocket::bind(bind).unwrap(),
            server,
        }))
        .unwrap()
    };
    ice_transfer(peer(), peer(), config, true).await;
    turn_server.abort();
}

async fn ice_transfer(a: QuicTransport, b: QuicTransport, cfg: IceConfig, relayed: bool) {
    let a_dir = tempfile::tempdir().unwrap();
    let b_dir = tempfile::tempdir().unwrap();
    let signaling = MemorySignaling::default();
    let ice = |quic, id| {
        IceTransport::new(
            quic,
            id,
            "rendezvous.test",
            signaling.endpoint(id),
            cfg.clone(),
        )
        .unwrap()
    };
    let alice = Identity::generate();
    let bob = Identity::generate();
    let a_ice = ice(a, alice.peer_id());
    let b_ice = ice(b, bob.peer_id());
    let a = start(alice, a_dir.path(), a_ice).await;
    let b = start(bob, b_dir.path(), b_ice).await;
    transfer(a, b, a_dir.path(), b_dir.path(), "ice", relayed).await;
}

struct TurnOnly {
    socket: NativeSocket,
    server: SocketAddr,
}

#[async_trait]
impl DatagramSocket for TurnOnly {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<Received> {
        loop {
            let packet = self.socket.recv_from(buffer).await?;
            if packet.source == self.server {
                return Ok(packet);
            }
        }
    }

    async fn send_to(
        &self,
        data: &[u8],
        target: SocketAddr,
        ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
    ) -> io::Result<()> {
        if target == self.server {
            self.socket.send_to(data, target, ip, ecn).await?;
        }
        Ok(())
    }
}
