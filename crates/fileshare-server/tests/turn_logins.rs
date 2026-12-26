//! TURN logins issued by the rendezvous hub work on the built-in TURN relay.

use axum::Router;
use fileshare_core::{store::now_secs, Identity};
use fileshare_nat::{
    datagram::{DatagramSocket, NativeSocket},
    turn::{self, Credentials, TurnClient, TurnConfig, TurnEndpoint},
    QuicTransport,
};
use fileshare_rendezvous::{
    client::{ClientConfig, RendezvousClient},
    pass::RelayPassBody,
    proto::RelayAccess,
    server::{axum_handler, Hub, HubConfig, TurnIssuer},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::TcpListener;

const SECRET: &[u8] = b"turn logins test secret only";

async fn hub(config: HubConfig) -> (Arc<Hub>, String, Identity) {
    let id = Identity::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub = Hub::new(id.clone(), config);
    let app = Router::new().route("/v2/ws", axum_handler(hub.clone()));
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (hub, format!("ws://{addr}/v2/ws"), id)
}

fn turn_server(ports: (u16, u16)) -> SocketAddr {
    let socket = Arc::new(NativeSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap());
    let addr = socket.local_addr().unwrap();
    let creds = Credentials {
        users: Default::default(),
        rest_secret: Some(SECRET.to_vec()),
    };
    let mut config = TurnConfig::new("fileshare.test", creds, addr.ip());
    config.allow_private_peers = true;
    config.relay_ports = Some(ports);
    tokio::spawn(turn::serve(socket, config));
    addr
}

fn free_udp_range(len: u16) -> (u16, u16) {
    // Find `len` consecutive free ports above an OS-chosen one.
    loop {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let lo = probe.local_addr().unwrap().port();
        drop(probe);
        if lo > u16::MAX - len {
            continue;
        }
        let hi = lo + len - 1;
        if (lo..=hi).all(|p| std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok()) {
            return (lo, hi);
        }
    }
}

#[tokio::test]
async fn issued_turn_logins_allocate_on_the_relay_and_respect_relay_access() {
    let ports = free_udp_range(4);
    let turn_addr = turn_server(ports);
    let issuer_key = Identity::generate();
    let mut config = HubConfig::default();
    config.relay.access = RelayAccess::Pass;
    config.relay.trusted_issuers = vec![issuer_key.peer_id()];
    config.turn = Some(TurnIssuer {
        secret: SECRET.to_vec(),
        urls: vec![format!("turn:{turn_addr}")],
        ttl: Duration::from_secs(120),
    });
    let (_hub, url, server_id) = hub(config).await;

    // A pass holder gets a login at authentication.
    let member = Identity::generate();
    let mut cfg = ClientConfig::new(&url);
    cfg.expected_server = Some(server_id.peer_id());
    cfg.passes =
        vec![
            RelayPassBody::new(issuer_key.peer_id(), member.peer_id(), now_secs(), 3_600)
                .sign(&issuer_key)
                .unwrap(),
        ];
    let client = RendezvousClient::connect_with_config(cfg, member.clone())
        .await
        .unwrap();
    let logins = client.cached_turn_credentials();
    assert_eq!(logins.len(), 1);
    let login = &logins[0];
    assert_eq!(login.urls, vec![format!("turn:{turn_addr}")]);
    assert!(login.username.ends_with(&format!(":{}", member.peer_id())));
    assert!(login.expires > now_secs() + 60 && login.expires <= now_secs() + 121);

    // It expires within ten minutes, so asking again renews it from the hub.
    let renewed = client.turn_credentials().await.unwrap();
    assert_eq!(renewed.len(), 1);

    // The TURN relay accepts it, and binds in the configured port range.
    let quic = QuicTransport::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut endpoint = TurnEndpoint::new(turn_addr, login.username.clone(), login.password.clone());
    endpoint.allow_private_peers = true;
    let allocation = TurnClient::allocate(&quic, endpoint).await.unwrap();
    let port = allocation.address().port();
    assert!(
        (ports.0..=ports.1).contains(&port),
        "relay port {port} outside {ports:?}"
    );

    // A tampered login is refused.
    let forged = TurnEndpoint::new(
        turn_addr,
        login.username.replace(':', ":x"),
        login.password.clone(),
    );
    assert!(TurnClient::allocate(&quic, forged).await.is_err());

    // Without a pass the peer may not relay, so it gets no TURN login either.
    let stranger = Identity::generate();
    let stranger_id = stranger.peer_id();
    let mut cfg = ClientConfig::new(&url);
    cfg.expected_server = Some(server_id.peer_id());
    let client = RendezvousClient::connect_with_config(cfg, stranger).await;
    let (client, stranger) = (client.unwrap(), stranger_id);
    assert!(client.cached_turn_credentials().is_empty());
    assert!(client.turn_credentials().await.unwrap().is_empty());

    // It gets one with a pass, and none any more without it.
    let pass = RelayPassBody::new(issuer_key.peer_id(), stranger, now_secs(), 3_600);
    let pass = pass.sign(&issuer_key).unwrap();
    client.set_passes(vec![pass]).await.unwrap();
    assert_eq!(client.turn_credentials().await.unwrap().len(), 1);
    client.set_passes(Vec::new()).await.unwrap();
    assert!(client.turn_credentials().await.unwrap().is_empty());
}

#[tokio::test]
async fn hubs_without_turn_issue_nothing() {
    let (_hub, url, _) = hub(HubConfig::default()).await;
    let client = RendezvousClient::connect(&url, Identity::generate())
        .await
        .unwrap();
    assert!(client.cached_turn_credentials().is_empty());
    assert!(client.turn_credentials().await.unwrap().is_empty());
}

#[test]
fn issued_password_is_turn_rest() {
    let issuer = TurnIssuer {
        secret: SECRET.to_vec(),
        urls: vec!["turn:x:1".into()],
        ttl: Duration::from_secs(600),
    };
    let peer = Identity::generate().peer_id();
    let c = issuer.credential(&peer, 1_000, None);
    assert_eq!(c.username, format!("1600:{peer}"));
    assert_eq!(
        c.password,
        turn::rest_password(SECRET, &c.username).unwrap()
    );
}
