use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use fileshare_core::Error;
use fileshare_nat::{
    datagram::{DatagramSocket, NativeSocket},
    turn::{self, Credentials, TurnClient, TurnConfig, TurnEndpoint},
    QuicTransport,
};
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

#[tokio::test]
async fn turn_requires_credentials_enforces_quotas_and_relays_permitted_datagrams() {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let socket = Arc::new(NativeSocket::bind(bind).unwrap());
    let addr = socket.local_addr().unwrap();
    let secret = b"turn testing only secret";
    let credentials = Credentials {
        users: [("valid".into(), "test-password".into())].into(),
        rest_secret: Some(secret.to_vec()),
    };
    let mut config = TurnConfig::new("fileshare.test", credentials, addr.ip());
    config.allow_private_peers = true;
    config.limits.allocations_per_user = 1;
    config.limits.max_lifetime = 4;
    let task = tokio::spawn(turn::serve(socket, config));

    let a = QuicTransport::bind(bind).unwrap();
    let b = QuicTransport::bind(bind).unwrap();
    let wrong = TurnEndpoint::new(addr, "valid", "wrong password");
    assert!(matches!(
        TurnClient::allocate(&b, wrong).await,
        Err(Error::Auth(_))
    ));
    let mut endpoint = TurnEndpoint::new(addr, "valid", "test-password");
    endpoint.allow_private_peers = true;
    let allocation = TurnClient::allocate(&a, endpoint.clone()).await.unwrap();
    let exhausted = TurnClient::allocate(&b, endpoint).await;
    assert!(matches!(exhausted, Err(Error::Protocol(reason)) if reason.contains("486")));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expired = format!("{}:temporary", now - 1);
    let expired_password = turn::rest_password(secret, &expired).unwrap();
    assert!(matches!(
        TurnClient::allocate(&b, TurnEndpoint::new(addr, expired, expired_password)).await,
        Err(Error::Auth(_))
    ));
    let temporary = format!("{}:temporary", now + 60);
    let password = turn::rest_password(secret, &temporary).unwrap();
    let mut temporary = TurnEndpoint::new(addr, temporary, password);
    temporary.allow_private_peers = true;
    let other = TurnClient::allocate(&b, temporary).await.unwrap();
    assert_ne!(other.address(), allocation.address());

    let peer = UdpSocket::bind(bind).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    assert!(allocation
        .send_to(b"no permission", peer_addr, None, None)
        .await
        .is_err());
    peer.send_to(b"forbidden", allocation.address())
        .await
        .unwrap();
    let mut buffer = vec![0; 1024];
    assert!(timeout(
        Duration::from_millis(100),
        allocation.recv_from(&mut buffer)
    )
    .await
    .is_err());
    allocation.permit(&[peer_addr]).await.unwrap();
    allocation
        .send_to(b"outbound", peer_addr, None, None)
        .await
        .unwrap();
    let (len, origin) = timeout(Duration::from_secs(2), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(origin, allocation.address());
    assert_eq!(&buffer[..len], b"outbound");

    sleep(Duration::from_millis(4400)).await;
    assert!(allocation.is_available(), "it should have been renewed");
    peer.send_to(b"inbound", allocation.address())
        .await
        .unwrap();
    let received = timeout(Duration::from_secs(2), allocation.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.source, peer_addr);
    assert_eq!(&buffer[..received.len], b"inbound");

    let relay = allocation.address();
    drop(allocation);
    timeout(Duration::from_secs(1), async {
        while UdpSocket::bind(relay).await.is_err() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("dropping TURN allocation should release its port");
    task.abort();
}

/// A server that was restarted has forgotten what it was asked to relay. The
/// first answer that says so ends the lease, so that a new one is made, and
/// not when it would have run out.
#[tokio::test]
async fn a_restarted_server_is_noticed() {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let serve = |at| {
        let socket = Arc::new(NativeSocket::bind(at).unwrap());
        let addr = socket.local_addr().unwrap();
        let credentials = Credentials {
            users: [("valid".into(), "test-password".into())].into(),
            ..Credentials::default()
        };
        let mut config = TurnConfig::new("fileshare.test", credentials, addr.ip());
        config.allow_private_peers = true;
        (tokio::spawn(turn::serve(socket, config)), addr)
    };
    let (server, addr) = serve(any);
    let quic = QuicTransport::bind(any).unwrap();
    let mut endpoint = TurnEndpoint::new(addr, "valid", "test-password");
    endpoint.allow_private_peers = true;
    let allocation = TurnClient::allocate(&quic, endpoint.clone()).await.unwrap();
    let peer = |port| SocketAddr::new([127, 0, 0, port].into(), 4000);
    allocation.permit(&[peer(2)]).await.unwrap();
    server.abort();
    let _ = server.await;
    let (_server, _) = serve(addr);
    assert!(allocation.is_available());
    assert!(allocation.permit(&[peer(3)]).await.is_err());
    assert!(!allocation.is_available());
    // It makes room for a new one, whoever still holds on to it.
    let again = timeout(Duration::from_secs(5), async {
        loop {
            match TurnClient::allocate(&quic, endpoint.clone()).await {
                Ok(new) => return new,
                Err(_) => sleep(Duration::from_millis(20)).await,
            }
        }
    });
    let again = again.await.expect("a new one");
    again.permit(&[peer(3)]).await.unwrap();
    assert!(again.is_available() && !allocation.is_available());
}

#[tokio::test]
async fn turn_channel_bind_handles_channel_data_and_rejects_rebinding() {
    use fileshare_nat::stun::codec::*;
    use md5::{Digest, Md5};

    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let socket = Arc::new(NativeSocket::bind(bind).unwrap());
    let control = socket.local_addr().unwrap();
    let credentials = Credentials {
        users: [("valid".into(), "test-password".into())].into(),
        ..Credentials::default()
    };
    let mut config = TurnConfig::new("fileshare.test", credentials, bind.ip());
    config.allow_private_peers = true;
    let task = tokio::spawn(turn::serve(socket, config));

    let client = UdpSocket::bind(bind).await.unwrap();
    client.connect(control).await.unwrap();
    let mut buffer = vec![0; 1024];
    let mut req = Builder::new(Class::Request, ALLOCATE, transaction_id().unwrap()).unwrap();
    req.field(REQUESTED_TRANSPORT, &[17, 0, 0, 0]).unwrap();
    let reply = control_exchange(&client, req, &mut buffer).await;
    assert_eq!(reply.error_code(), Some(401));
    let realm = reply.field(REALM).unwrap().to_vec();
    let nonce = reply.field(NONCE).unwrap().to_vec();
    let key = Md5::digest(b"valid:fileshare.test:test-password");
    let sign = |request: &mut Builder| {
        request.field(USERNAME, b"valid").unwrap();
        request.field(REALM, &realm).unwrap();
        request.field(NONCE, &nonce).unwrap();
        request.sign(Integrity::Sha1, &key).unwrap();
    };
    let mut req = Builder::new(Class::Request, ALLOCATE, transaction_id().unwrap()).unwrap();
    req.field(REQUESTED_TRANSPORT, &[17, 0, 0, 0]).unwrap();
    sign(&mut req);
    let response = control_exchange(&client, req, &mut buffer).await;
    assert_eq!(response.class, Class::Success);
    response.verify(Integrity::Sha1, &key).unwrap();
    let relay = response.address(XOR_RELAYED_ADDRESS).unwrap();
    let peer = UdpSocket::bind(bind).await.unwrap();
    let other_peer = UdpSocket::bind(bind).await.unwrap();

    let chan = 0x4010;
    for (peer, error) in [
        (peer.local_addr().unwrap(), None),
        (other_peer.local_addr().unwrap(), Some(400)),
    ] {
        let mut req =
            Builder::new(Class::Request, CHANNEL_BIND, transaction_id().unwrap()).unwrap();
        req.number(CHANNEL_NUMBER, chan << 16).unwrap();
        req.address(XOR_PEER_ADDRESS, peer).unwrap();
        sign(&mut req);
        let response = control_exchange(&client, req, &mut buffer).await;
        assert_eq!(response.error_code(), error);
        assert_eq!(
            response.class,
            if error.is_none() {
                Class::Success
            } else {
                Class::Error
            }
        );
        response.verify(Integrity::Sha1, &key).unwrap();
    }

    client.send(b"\x40\x10\x00\x03abc\0").await.unwrap();
    let (len, origin) = timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(origin, relay);
    assert_eq!(&buffer[..len], b"abc");
    peer.send_to(b"reply", relay).await.unwrap();
    let len = timeout(Duration::from_secs(1), client.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..len], b"\x40\x10\x00\x05reply");
    task.abort();
}

async fn control_exchange<'a>(
    socket: &UdpSocket,
    builder: fileshare_nat::stun::codec::Builder,
    bytes: &'a mut [u8],
) -> fileshare_nat::stun::codec::Message<'a> {
    socket.send(&builder.finish(true).unwrap()).await.unwrap();
    let len = timeout(Duration::from_secs(1), socket.recv(bytes))
        .await
        .unwrap()
        .unwrap();
    fileshare_nat::stun::codec::Message::parse(&bytes[..len]).unwrap()
}

/// While a computer sleeps, its clock stands still and the server's doesn't. What it had there isn't
/// used after that.
#[tokio::test]
async fn an_address_is_gone_after_a_long_sleep() {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let socket = Arc::new(NativeSocket::bind(any).unwrap());
    let addr = socket.local_addr().unwrap();
    let credentials = Credentials {
        users: [("valid".into(), "test-password".into())].into(),
        ..Credentials::default()
    };
    let mut config = TurnConfig::new("fileshare.test", credentials, addr.ip());
    config.limits.max_lifetime = 2;
    let _server = tokio::spawn(turn::serve(socket, config));
    let quic = QuicTransport::bind(any).unwrap();
    let endpoint = TurnEndpoint::new(addr, "valid", "test-password");
    let allocation = TurnClient::allocate(&quic, endpoint).await.unwrap();
    assert!(allocation.is_available());
    tokio::time::pause();
    std::thread::sleep(Duration::from_millis(2100));
    assert!(!allocation.is_available());
}
