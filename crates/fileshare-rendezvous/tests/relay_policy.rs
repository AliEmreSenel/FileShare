//! Relay access control, quotas and connection caps.

use axum::Router;
use fileshare_core::{
    store::now_secs,
    transport::{Link, Transport},
    Error, Identity,
};
use fileshare_rendezvous::{
    client::{ClientConfig, RendezvousClient},
    pass::{RelayPassBody, SignedRelayPass},
    proto::{Limits, RelayAccess},
    quic::{bind_quic_server, serve_quic},
    server::{axum_handler, Hub, HubConfig, PeerLimits, RelayRequire},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::{net::TcpListener, sync::watch};
use tokio_tungstenite::connect_async;

struct Server {
    addr: SocketAddr,
    quic: SocketAddr,
    hub: Arc<Hub>,
    id: Identity,
}

impl Server {
    async fn start(config: HubConfig) -> Self {
        Self::start_with(Identity::generate(), config).await
    }

    async fn start_with(id: Identity, config: HubConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = Hub::new(id.clone(), config);
        // As behind a proxy, for a device from another address.
        let from = |mut req: axum::extract::Request| async {
            if let Some(ip) = req.uri().path().strip_prefix("/from/") {
                let ip = ip.parse().unwrap();
                req.headers_mut().insert("x-forwarded-for", ip);
            }
            req
        };
        let app = Router::new()
            .route("/v2/ws", axum_handler(hub.clone()))
            .route("/from/{ip}", axum_handler(hub.clone()))
            .layer(axum::middleware::map_request(from));
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let any = "127.0.0.1:0".parse().unwrap();
        let end = bind_quic_server(any, &id, &["127.0.0.1".into()]).unwrap();
        let quic = end.local_addr().unwrap();
        let (hold, over) = watch::channel(false);
        let serve = serve_quic(end, hub.clone(), over);
        tokio::spawn(async move {
            let _hold = hold;
            serve.await
        });
        Self {
            addr,
            quic,
            hub,
            id,
        }
    }

    fn url(&self) -> String {
        format!("ws://{}/v2/ws", self.addr)
    }

    async fn client(&self, id: &Identity, passes: Vec<SignedRelayPass>) -> RendezvousClient {
        let mut cfg = ClientConfig::new(self.url());
        cfg.passes = passes;
        cfg.expected_server = Some(self.id.peer_id());
        RendezvousClient::connect_with_config(cfg, id.clone())
            .await
            .unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.hub.shutdown();
    }
}

fn pass_for(
    issuer: &Identity,
    subject: &Identity,
    f: impl FnOnce(&mut RelayPassBody),
) -> SignedRelayPass {
    let mut body = RelayPassBody::new(issuer.peer_id(), subject.peer_id(), now_secs(), 3_600);
    f(&mut body);
    body.sign(issuer).unwrap()
}

/// The server takes a moment to see that someone left.
async fn until_let_in<F>(connect: impl Fn() -> F) -> RendezvousClient
where
    F: std::future::Future<Output = Result<RendezvousClient, Error>>,
{
    for _ in 0..300 {
        if let Ok(client) = connect().await {
            return client;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("there's never a place");
}

async fn connect_pair(a: &RendezvousClient, b: &RendezvousClient) -> Option<(Link, Link)> {
    let mut lb = b.listen().await.unwrap();
    let out = a.dial(&b.relay_address()).await.ok()?;
    let inc = tokio::time::timeout(Duration::from_secs(30), lb.accept())
        .await
        .ok()?
        .ok()?;
    Some((out, inc))
}

fn pass_mode(issuer: &Identity) -> HubConfig {
    let mut cfg = HubConfig::default();
    cfg.relay.access = RelayAccess::Pass;
    cfg.relay.trusted_issuers = vec![issuer.peer_id()];
    cfg
}

#[tokio::test]
async fn pass_holders_relay_and_stay_reachable_by_anyone() {
    let owner = Identity::generate();
    let srv = Server::start(pass_mode(&owner)).await;
    let (friend, stranger, other) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );

    let c_friend = srv
        .client(
            &friend,
            vec![pass_for(&owner, &friend, |b| {
                b.label = Some("friends".into())
            })],
        )
        .await;
    let c_stranger = srv.client(&stranger, vec![]).await;
    let c_other = srv.client(&other, vec![]).await;

    // The challenge advertises the policy.
    let limits = c_friend.limits().unwrap();
    assert_eq!(limits.relay_access, RelayAccess::Pass);
    assert_eq!(limits.pass_issuers, vec![owner.peer_id()]);

    let u = c_friend.relay_usage().await.unwrap();
    assert!(u.authorized);
    assert!(u.pass_expires.is_some());
    assert!(!c_stranger.relay_usage().await.unwrap().authorized);

    // Authorized opener, and an authorized target dialled by a stranger.
    let (mut a, mut b) = connect_pair(&c_friend, &c_stranger)
        .await
        .expect("friend -> stranger");
    a.io.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    b.io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    assert!(
        connect_pair(&c_stranger, &c_friend).await.is_some(),
        "stranger -> friend"
    );

    // Two strangers cannot use the relay.
    assert!(
        connect_pair(&c_stranger, &c_other).await.is_none(),
        "stranger -> stranger"
    );
}

/// Who has a pass can be reached by everyone, and pays for it. What that costs
/// is up to them: someone they don't answer can't use up their quota.
#[tokio::test]
async fn strangers_cost_little() {
    let owner = Identity::generate();
    let srv = Server::start(pass_mode(&owner)).await;
    let (friend, stranger) = (Identity::generate(), Identity::generate());
    let friend = srv
        .client(&friend, vec![pass_for(&owner, &friend, |_| {})])
        .await;
    let stranger = srv.client(&stranger, vec![]).await;
    let spent = async || friend.relay_usage().await.unwrap().day_bytes;

    let (mut out, _in) = connect_pair(&stranger, &friend).await.unwrap();
    let much = vec![0; 1 << 20];
    let sent = async {
        out.io.write_all(&much).await?;
        out.io.flush().await?;
        out.io.read_u8().await
    };
    let ended = tokio::time::timeout(Duration::from_secs(5), sent).await;
    ended.expect("it goes on").unwrap_err();
    assert!(spent().await <= 128 * 1024, "{}", spent().await);

    // Once they answer, as much as anyone.
    let (mut out, mut arrived) = connect_pair(&stranger, &friend).await.unwrap();
    arrived.io.write_all(b"yes").await.unwrap();
    arrived.io.flush().await.unwrap();
    out.io.read_exact(&mut [0; 3]).await.unwrap();
    let mut came = vec![0; much.len()];
    let both = async { tokio::join!(out.io.write_all(&much), arrived.io.read_exact(&mut came)) };
    let (wrote, read) = tokio::time::timeout(Duration::from_secs(20), both)
        .await
        .unwrap();
    assert!(wrote.is_ok() && read.is_ok());
}

/// A device that lost its connection has four channels to another one that it
/// doesn't use any more. The server doesn't know yet, and lets it have new ones.
#[tokio::test]
async fn a_lost_connection_takes_no_channels() {
    let srv = Server::start(HubConfig::default()).await;
    let (phone, to) = (Identity::generate(), Identity::generate());
    let to = srv.client(&to, vec![]).await;
    let _listens = to.listen().await.unwrap();
    let mut open = Vec::new();
    for _ in 0..3 {
        let phone = srv.client(&phone, vec![]).await;
        for _ in 0..4 {
            let link = phone.dial(&to.relay_address()).await.unwrap();
            open.push((link, phone.clone()));
        }
        // Four of one connection are enough.
        assert!(phone.dial(&to.relay_address()).await.is_err());
    }
}

#[tokio::test]
async fn require_both_and_bad_passes() {
    let owner = Identity::generate();
    let mut cfg = pass_mode(&owner);
    cfg.relay.require = RelayRequire::Both;
    let relay_id = Identity::generate();
    let srv = Server::start_with(relay_id.clone(), cfg).await;
    let (a, b, c, d) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let rogue = Identity::generate();

    let ca = srv
        .client(
            &a,
            vec![pass_for(&owner, &a, |x| x.relay = Some(relay_id.peer_id()))],
        )
        .await;
    let cb = srv.client(&b, vec![pass_for(&owner, &b, |_| {})]).await;
    // Bound to another relay, and signed by an untrusted key.
    let cc = srv
        .client(
            &c,
            vec![pass_for(&owner, &c, |x| x.relay = Some(rogue.peer_id()))],
        )
        .await;
    let cd = srv.client(&d, vec![pass_for(&rogue, &d, |_| {})]).await;

    assert!(connect_pair(&ca, &cb).await.is_some());
    assert!(
        connect_pair(&ca, &cc).await.is_none(),
        "both must be authorized"
    );
    assert!(connect_pair(&cd, &ca).await.is_none());
    assert!(!cc.relay_usage().await.unwrap().authorized);
    assert!(!cd.relay_usage().await.unwrap().authorized);
}

#[tokio::test]
async fn expected_server_identity_is_enforced() {
    let srv = Server::start(HubConfig::default()).await;
    let mut cfg = ClientConfig::new(srv.url());
    cfg.expected_server = Some(Identity::generate().peer_id());
    cfg.reconnect_max = Duration::from_millis(200);
    let res = tokio::time::timeout(
        Duration::from_secs(30),
        RendezvousClient::connect_with_config(cfg, Identity::generate()),
    )
    .await;
    let res = res.expect("it says nothing").map(|_| ());
    assert!(matches!(res, Err(Error::Auth(_))), "{res:?}");
}

#[tokio::test]
async fn daily_quota_is_charged_to_the_authorized_side() {
    let owner = Identity::generate();
    let mut cfg = pass_mode(&owner);
    cfg.relay.daily_bytes_per_peer = 1 << 30;
    let dir = tempfile::tempdir().unwrap();
    cfg.dir = Some(dir.path().into());
    let srv = Server::start(cfg.clone()).await;
    let (friend, stranger) = (Identity::generate(), Identity::generate());
    // The pass lowers the friend's daily quota to 32 KiB.
    let c_friend = srv
        .client(
            &friend,
            vec![pass_for(&owner, &friend, |b| {
                b.daily_bytes = Some(32 * 1024)
            })],
        )
        .await;
    let c_stranger = srv.client(&stranger, vec![]).await;
    assert_eq!(
        c_friend.relay_usage().await.unwrap().day_limit,
        Some(32 * 1024)
    );

    // The stranger sends; the friend (the only authorized side) pays.
    let (mut out, mut inc) = connect_pair(&c_stranger, &c_friend).await.unwrap();
    let writer = tokio::spawn(async move {
        let chunk = vec![7u8; 8 * 1024];
        for _ in 0..16 {
            if out.io.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = out.io.flush().await;
        out
    });
    let mut got = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        match tokio::time::timeout(Duration::from_secs(3), inc.io.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => got += n,
        }
    }
    let _ = writer.await;
    assert!(got <= 40 * 1024, "quota not enforced: {got} bytes relayed");
    assert!(got >= 32 * 1024, "quota cut too early: {got}");

    // Those who wait for it are told why.
    let said = match c_stranger.dial(&c_friend.relay_address()).await {
        Err(e) => e.to_string(),
        Ok(_) => "it's open".into(),
    };
    assert!(said.contains("quota"), "{said}");

    let fu = c_friend.relay_usage().await.unwrap();
    assert!(fu.day_bytes >= 32 * 1024);
    assert_eq!(c_stranger.relay_usage().await.unwrap().day_bytes, 0);
    assert!(
        connect_pair(&c_stranger, &c_friend).await.is_none(),
        "over quota"
    );

    // It survives a restart.
    let used = fu.month_bytes;
    srv.hub.shutdown();
    let srv = Server::start(cfg).await;
    let c_friend = srv.client(&friend, vec![]).await;
    assert_eq!(c_friend.relay_usage().await.unwrap().month_bytes, used);
}

#[tokio::test]
async fn allowlist_denylist_and_overrides() {
    let (vip, plain, banned) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let mut cfg = HubConfig::default();
    cfg.relay.access = RelayAccess::Allowlist;
    cfg.relay.peers.insert(
        vip.peer_id(),
        PeerLimits {
            allow: Some(true),
            bytes_per_sec: Some(123_456),
            max_channels: Some(3),
            ..Default::default()
        },
    );
    cfg.relay.peers.insert(
        banned.peer_id(),
        PeerLimits {
            allow: Some(false),
            ..Default::default()
        },
    );
    let srv = Server::start(cfg).await;
    let c_vip = srv.client(&vip, vec![]).await;
    let c_plain = srv.client(&plain, vec![]).await;
    let c_banned = srv.client(&banned, vec![]).await;

    let u = c_vip.relay_usage().await.unwrap();
    assert!(u.authorized);
    assert_eq!((u.bytes_per_sec, u.max_channels), (123_456, 3));
    assert!(connect_pair(&c_plain, &c_vip).await.is_some());
    assert!(
        connect_pair(&c_vip, &c_banned).await.is_none(),
        "banned peers are not even targets"
    );
    assert!(connect_pair(&c_plain, &c_banned).await.is_none());
}

#[tokio::test]
async fn global_channel_cap() {
    let mut cfg = HubConfig::default();
    cfg.relay.max_total_channels = 1;
    let srv = Server::start(cfg).await;
    let ids: Vec<_> = (0..4).map(|_| Identity::generate()).collect();
    let mut cs = Vec::new();
    for id in &ids {
        cs.push(srv.client(id, vec![]).await);
    }
    let _first = connect_pair(&cs[0], &cs[1]).await.expect("first channel");
    assert!(
        connect_pair(&cs[2], &cs[3]).await.is_none(),
        "second channel exceeds the global cap"
    );
}

/// A stranger who opens all the channels to a device keeps nobody else from it,
/// nor it from opening its own.
#[tokio::test]
async fn nobody_takes_all_channels_to_a_device() {
    let mut cfg = HubConfig::default();
    cfg.limits.relay_max_channels = 4;
    cfg.trust_proxy_headers = true;
    let srv = Server::start(cfg).await;
    let from = |ip: &'static str| {
        let cfg = ClientConfig::new(format!("ws://{}/from/{ip}", srv.addr));
        RendezvousClient::connect_with_config(cfg, Identity::generate())
    };
    let bob = from("198.51.100.1").await.unwrap();
    let ann = from("198.51.100.2").await.unwrap();
    let _listens = (bob.listen().await.unwrap(), ann.listen().await.unwrap());
    let to_bob = bob.relay_address();
    let mut open = Vec::new();
    for _ in 0..4 {
        // Another key each time costs nothing.
        let stranger = from("203.0.113.9").await.unwrap();
        open.push((stranger.dial(&to_bob).await.unwrap(), stranger));
    }
    let more = from("203.0.113.9").await.unwrap();
    assert!(more.dial(&to_bob).await.is_err());
    let _anns = ann.dial(&to_bob).await.unwrap();
    let _his = bob.dial(&ann.relay_address()).await.unwrap();
    // The first of the stranger's is closed.
    let first = &mut open[0].0.io;
    let ended = tokio::time::timeout(Duration::from_secs(30), first.read_u8());
    ended.await.expect("it's still open").unwrap_err();
}

/// A link works as long as someone has it, and no longer does its connection.
#[tokio::test]
async fn a_link_keeps_its_connection() {
    keeps_its_connection(false).await;
}

#[tokio::test]
async fn a_link_keeps_its_connection_over_quic() {
    keeps_its_connection(true).await;
}

async fn keeps_its_connection(quic: bool) {
    let srv = Server::start(HubConfig {
        max_total_connections: 2,
        ..Default::default()
    })
    .await;
    let url = match quic {
        true => format!("quic://{}", srv.quic),
        false => srv.url(),
    };
    let connect = || async {
        let id = Identity::generate();
        let cfg = ClientConfig::new(url.clone());
        RendezvousClient::connect_with_config(cfg, id).await
    };
    let (a, b) = (connect().await.unwrap(), connect().await.unwrap());
    let (mut out, mut arrived) = connect_pair(&a, &b).await.unwrap();
    drop((a, b));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut got = [0; 5];
    out.io.write_all(b"hello").await.unwrap();
    out.io.flush().await.unwrap();
    arrived.io.read_exact(&mut got).await.unwrap();
    // It's told why.
    let full = connect().await.err().expect("both are still there");
    assert!(full.to_string().contains("too_many_connections"), "{full}");

    // The last words arrive, however many.
    let last: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let read = async {
        let mut all = Vec::new();
        arrived.io.read_to_end(&mut all).await.unwrap();
        all
    };
    let said = async {
        out.io.write_all(&last).await.unwrap();
        out.io.shutdown().await.unwrap();
        drop(out);
    };
    assert!(tokio::join!(said, read).1 == last);
    drop(arrived);
    let _both = [until_let_in(connect).await, until_let_in(connect).await];
}

/// Connections that say nothing, all of one address, keep nobody of another one
/// from a relay on a device, and most of them are gone soon.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn silence_takes_no_places() {
    use fileshare_rendezvous::quic::{serve_tls_ws_listener, server_tls_config};
    use tokio::net::TcpSocket;
    let srv = Server::start(HubConfig {
        max_total_connections: 512,
        ..HubConfig::default()
    })
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let tls = server_tls_config(&srv.id, &["127.0.0.1".into()], None).unwrap();
    let (_hold, over) = watch::channel(false);
    tokio::spawn(serve_tls_ws_listener(listener, tls, srv.hub.clone(), over));
    let mut silent = Vec::new();
    for _ in 0..300 {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        silent.push(socket.connect(at).await.unwrap());
    }
    let mut cfg = ClientConfig::new(format!("wss://{at}/v2/ws"));
    cfg.expected_server = Some(srv.id.peer_id());
    let one = RendezvousClient::connect_with_config(cfg, Identity::generate());
    let soon = tokio::time::timeout(Duration::from_secs(30), one);
    soon.await.expect("there's no room").unwrap();
    let mut open = 0;
    for mut tcp in silent {
        let read = tcp.read_u8();
        open += usize::from(
            tokio::time::timeout(Duration::from_millis(5), read)
                .await
                .is_err(),
        );
    }
    assert!((1..=64).contains(&open), "{open}");
}

/// Nor do those that get as far as being asked who they are, wherever they come
/// from.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn who_says_nothing_takes_no_places() {
    use tokio::net::TcpSocket;
    let srv = Server::start(HubConfig {
        max_total_connections: 512,
        ..HubConfig::default()
    })
    .await;
    let silent = (2..42).flat_map(|n| std::iter::repeat_n(n, 16)).map(|n| {
        let at = srv.addr;
        async move {
            let socket = TcpSocket::new_v4().unwrap();
            socket
                .bind(format!("127.0.0.{n}:0").parse().unwrap())
                .unwrap();
            let tcp = socket.connect(at).await.unwrap();
            let url = format!("ws://{at}/v2/ws");
            tokio_tungstenite::client_async(url, tcp).await.unwrap().0
        }
    });
    let silent = futures::future::join_all(silent).await;
    let cfg = ClientConfig::new(format!("ws://{}/v2/ws", srv.addr));
    let one = RendezvousClient::connect_with_config(cfg, Identity::generate());
    let soon = tokio::time::timeout(Duration::from_secs(30), one);
    soon.await.expect("there's no room").unwrap();
    drop(silent);
}

/// Where IPv6 lets nothing but the first small packets through, the server is
/// reached over IPv4.
#[tokio::test]
async fn half_a_connection_is_none() {
    let srv = Server::start(HubConfig::default()).await;
    let Ok(silent) = TcpListener::bind(("::1", srv.addr.port())).await else {
        return;
    };
    let holds = tokio::spawn(async move {
        let mut all = Vec::new();
        while let Ok(one) = silent.accept().await {
            all.push(one);
        }
    });
    let cfg = ClientConfig::new(format!("ws://localhost:{}/v2/ws", srv.addr.port()));
    let connect = RendezvousClient::connect_with_config(cfg, Identity::generate());
    let soon = tokio::time::timeout(Duration::from_secs(8), connect);
    soon.await.expect("it waits for IPv6").unwrap();
    holds.abort();
}

#[tokio::test]
async fn per_ip_and_global_connection_caps() {
    let (each, all) = (
        HubConfig {
            max_connections_per_ip: 2,
            ..Default::default()
        },
        HubConfig {
            max_total_connections: 2,
            ..Default::default()
        },
    );
    for cfg in [each, all] {
        let srv = Server::start(cfg).await;
        // Who hasn't said yet who they are doesn't take anyone's place.
        let (_silent, _) = connect_async(srv.url()).await.unwrap();
        let one = || async {
            let cfg = ClientConfig::new(srv.url());
            RendezvousClient::connect_with_config(cfg, Identity::generate()).await
        };
        let (a, _b) = (one().await.unwrap(), one().await.unwrap());
        let why = one()
            .await
            .err()
            .expect("there's no place left")
            .to_string();
        assert!(why.contains("connection"), "{why}");
        // Places are free again when sessions end.
        drop(a);
        until_let_in(one).await;
    }
}

#[tokio::test]
async fn global_bandwidth_cap_throttles() {
    let mut cfg = HubConfig {
        limits: Limits {
            relay_bytes_per_sec: 10 << 20,
            ..Limits::default()
        },
        ..Default::default()
    };
    cfg.relay.global_bytes_per_sec = 16 * 1024;
    let srv = Server::start(cfg).await;
    let (a, b) = (Identity::generate(), Identity::generate());
    let (ca, cb) = (srv.client(&a, vec![]).await, srv.client(&b, vec![]).await);
    let (mut out, mut inc) = connect_pair(&ca, &cb).await.unwrap();
    let start = tokio::time::Instant::now();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 48 * 1024];
        inc.io.read_exact(&mut buf).await.unwrap();
    });
    out.io.write_all(&vec![1u8; 48 * 1024]).await.unwrap();
    out.io.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), reader)
        .await
        .unwrap()
        .unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn passes_can_be_presented_mid_session() {
    let owner = Identity::generate();
    let srv = Server::start(pass_mode(&owner)).await;
    let (a, b) = (Identity::generate(), Identity::generate());
    let ca = srv.client(&a, vec![]).await;
    let cb = srv.client(&b, vec![]).await;
    assert!(connect_pair(&ca, &cb).await.is_none());

    let usage = ca
        .set_passes(vec![pass_for(&owner, &a, |x| {
            x.bytes_per_sec = Some(777_777)
        })])
        .await
        .unwrap()
        .unwrap();
    assert!(usage.authorized);
    assert_eq!(usage.bytes_per_sec, 777_777);
    assert!(connect_pair(&ca, &cb).await.is_some());

    // Passes for other subjects or untrusted issuers are filtered out.
    let usage = ca
        .set_passes(vec![pass_for(&owner, &b, |_| {})])
        .await
        .unwrap()
        .unwrap();
    assert!(!usage.authorized);
}

mod pool {
    use super::*;
    use fileshare_core::transport::Address;
    use fileshare_rendezvous::pool::{RelayPool, RelayTarget};

    async fn echo_once(
        pool_a: &RelayPool,
        listener_b: &mut Box<dyn fileshare_core::transport::Listener>,
        addr: &Address,
    ) -> bool {
        let Ok(Ok(mut out)) = tokio::time::timeout(Duration::from_secs(5), pool_a.dial(addr)).await
        else {
            return false;
        };
        let Ok(Ok(mut inc)) =
            tokio::time::timeout(Duration::from_secs(3), listener_b.accept()).await
        else {
            return false;
        };
        out.io.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        inc.io.read_exact(&mut buf).await.unwrap();
        &buf == b"ping"
    }

    #[tokio::test]
    async fn routes_by_host_dials_on_demand_and_pins_relay_keys() {
        let s1 = Server::start(HubConfig::default()).await;
        let s2 = Server::start(HubConfig::default()).await;
        let (a, b) = (Identity::generate(), Identity::generate());

        let pa = RelayPool::new(a.clone(), ClientConfig::new(""));
        pa.add_home(&s1.url(), None).unwrap();
        let pb = RelayPool::new(b.clone(), ClientConfig::new(""));
        let b1 = pb.add_home(&s1.url(), None).unwrap();
        let b2 = pb.add_home(&s2.url(), Some(s2.id.peer_id())).unwrap();
        let mut lb = pb.listen().await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let via1 = pb.address_via(&b1);
        let via2 = pb.address_via(&b2);
        assert_eq!(
            RelayTarget::parse(&via2).unwrap().relay,
            Some(s2.id.peer_id())
        );
        assert_eq!(lb.addresses().len(), 2);

        // Through the shared home relay, and through s2 (not configured on A).
        assert!(echo_once(&pa, &mut lb, &via1).await, "via home relay");
        assert!(
            echo_once(&pa, &mut lb, &via2).await,
            "via on-demand pinned relay"
        );

        // A relay answering with another key is refused.
        let mut wrong = RelayTarget::parse(&via2).unwrap();
        wrong.relay = Some(Identity::generate().peer_id());
        assert!(
            !echo_once(&pa, &mut lb, &wrong.to_address()).await,
            "impostor relay"
        );
    }
}

#[tokio::test]
async fn probe_dials_back_to_the_callers_own_address() {
    let home = Server::start(HubConfig::default()).await;
    let relay_id = Identity::generate();
    let relay = Server::start_with(relay_id.clone(), HubConfig::default()).await;
    let c = home.client(&Identity::generate(), vec![]).await;
    let (url, key) = c.probe(relay.addr.port()).await.unwrap();
    assert_eq!(key, relay_id.peer_id());
    assert!(url.starts_with("ws://127.0.0.1:"), "{url}");

    // Nothing listening there.
    let free = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    assert!(c.probe(free).await.is_err());
    assert!(c.probe(0).await.is_err());
}

#[tokio::test]
async fn v2_common_and_group_passes_enforce_groups_on_hub() {
    let issuer = Identity::generate();
    let alice = Identity::generate();
    let bob = Identity::generate();

    let mut cfg = HubConfig::default();
    cfg.relay.access = RelayAccess::Pass;
    cfg.relay.trusted_issuers = vec![issuer.peer_id()];
    cfg.relay.groups = vec!["crew".into()];
    let srv = Server::start(cfg).await;

    // A common group pass for "crew" authorizes any peer on this relay.
    let crew_pass = RelayPassBody::new_v2(
        issuer.peer_id(),
        None,
        Some("crew".into()),
        now_secs(),
        3600,
    )
    .sign(&issuer)
    .unwrap();
    let other_group_pass = RelayPassBody::new_v2(
        issuer.peer_id(),
        None,
        Some("other".into()),
        now_secs(),
        3600,
    )
    .sign(&issuer)
    .unwrap();

    let c_alice = srv.client(&alice, vec![crew_pass]).await;
    assert!(c_alice.relay_usage().await.unwrap().authorized);

    let c_bob = srv.client(&bob, vec![other_group_pass]).await;
    assert!(!c_bob.relay_usage().await.unwrap().authorized);
}
