mod common;

use async_trait::async_trait;
use fileshare_core::{
    crypto::noise::{NoiseXxAesGcm, SUITE_AESGCM},
    engine::{events::Event, AcceptOptions, NodeBuilder, NodeConfig, SendOptions},
    store::Status,
    transport::{Address, AsyncLink, Link, Listener, Signals, Transport},
    Identity, PeerId, Result,
};
use fileshare_rendezvous::client::RendezvousClient;
use fileshare_webrtc::{Config, WebRtcTransport};
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, MutexGuard,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    time::{sleep, timeout},
};

#[tokio::test]
async fn nodes_transfer_over_loopback_data_channels() {
    transfer(false).await;
}

#[tokio::test]
async fn disconnected_data_channel_reconnects_and_resumes() {
    transfer(true).await;
}

async fn transfer(drop_first: bool) {
    timeout(Duration::from_secs(40), async {
        let (url, hub) = common::hub().await;
        let tmp = tempfile::tempdir().unwrap();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let acl = RendezvousClient::connect(&url, alice.clone())
            .await
            .unwrap();
        let bcl = RendezvousClient::connect(&url, bob.clone()).await.unwrap();
        let rtc = |identity: &Identity, client: RendezvousClient| {
            WebRtcTransport::new(
                identity.peer_id(),
                vec![client],
                Config {
                    bind: vec!["127.0.0.1:0".parse().unwrap()],
                    ..Config::default()
                },
            )
            .unwrap()
        };
        let at = rtc(&alice, acl.clone());
        let bt = rtc(&bob, bcl.clone());
        let bt_addresses = bt.addresses();
        let dropped = Arc::new(AtomicBool::new(false));
        let transport: Arc<dyn Transport> = if drop_first {
            Arc::new(DropFirst {
                rtc: at,
                dropped: dropped.clone(),
            })
        } else {
            Arc::new(at)
        };
        let cfg = |name| {
            let mut cfg = NodeConfig::new(
                tmp.path().join(name),
                tmp.path().join(format!("{name}-received")),
            );
            cfg.tick = Duration::from_millis(50);
            cfg.reconnect_base = Duration::from_millis(50);
            cfg.max_inflight = 2;
            cfg
        };
        let a = NodeBuilder::new(alice, cfg("alice"))
            .transport(transport)
            .discovery(Arc::new(acl.clone()))
            .suite(Arc::new(NoiseXxAesGcm))
            .start()
            .await
            .unwrap();
        let b = NodeBuilder::new(bob, cfg("bob"))
            .transport(Arc::new(bt))
            .discovery(Arc::new(bcl.clone()))
            .suite(Arc::new(NoiseXxAesGcm))
            .start()
            .await
            .unwrap();
        let mut events = a.subscribe();
        let code = b.create_code(Duration::from_secs(60)).await.unwrap();
        assert_eq!(
            a.pair_with_code(&code, &bt_addresses).await.unwrap(),
            b.peer_id()
        );
        // Incompressible and without repeats, so compression and dedup
        // can't shrink it below the point where the link is cut.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let payload: Vec<u8> = (0..2_500_000u32)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect();
        let source = tmp.path().join("payload.bin");
        std::fs::write(&source, &payload).unwrap();
        let id = a
            .send(b.peer_id(), vec![source], SendOptions::default())
            .await
            .unwrap();
        while b.transfer(&id).is_none() {
            sleep(Duration::from_millis(20)).await;
        }
        b.accept(id, AcceptOptions::default()).unwrap();
        loop {
            let receiver = b.transfer(&id).unwrap();
            let sender = a.transfer(&id).unwrap();
            assert!(!matches!(receiver.status, Status::Failed { .. }));
            assert!(!matches!(sender.status, Status::Failed { .. }));
            if receiver.status == Status::Completed && sender.status == Status::Completed {
                assert_eq!(
                    std::fs::read(receiver.files[0].destination.as_ref().unwrap()).unwrap(),
                    payload
                );
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        let mut sessions = 0;
        let mut disconnected = false;
        while let Ok(event) = events.try_recv() {
            match event {
                Event::SessionUp { info, suite, .. } => {
                    assert_eq!(info.transport, "webrtc");
                    assert!(!info.relayed);
                    assert_eq!(suite, SUITE_AESGCM);
                    sessions += 1;
                }
                Event::SessionDown { .. } => disconnected = true,
                _ => {}
            }
        }
        if drop_first {
            assert!(dropped.load(Ordering::SeqCst));
            assert!(
                disconnected && sessions >= 2,
                "transfer must establish a new session"
            );
        } else {
            assert!(sessions >= 1);
        }
        a.shutdown();
        b.shutdown();
        acl.shutdown();
        bcl.shutdown();
        hub.abort();
    })
    .await
    .expect("loopback transfer timed out");
}

/// Where some adapter leads nowhere, some ways to reach a device are found
/// late or never. Nobody waits for them, and the other device hears of them.
#[tokio::test]
async fn ways_found_late_hold_up_nothing() {
    let (url, hub) = common::hub().await;
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let device = async |silent: bool| {
        let me = Identity::generate();
        let client = RendezvousClient::connect(&url, me.clone()).await.unwrap();
        let server = match silent {
            true => "127.0.0.1:9".into(),
            false => stun.local_addr().unwrap().to_string(),
        };
        let config = Config {
            bind: vec!["127.0.0.1:0".parse().unwrap()],
            stun_servers: vec![format!("stun:{server}")],
            ..Config::default()
        };
        let rtc = WebRtcTransport::new(me.peer_id(), vec![client.clone()], config).unwrap();
        (rtc, client)
    };

    let (a, _) = device(true).await;
    let (b, _) = device(true).await;
    let mut incoming = b.listen().await.unwrap();
    let (to, start) = (b.addresses().remove(0), Instant::now());
    let (out, came) = tokio::join!(a.dial(&to), incoming.accept());
    assert!(out.is_ok() && came.is_ok());
    let took = start.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");

    // Someone who only listens, and a server that takes its time.
    let ((a, _), (b, listens)) = (device(false).await, device(true).await);
    let mut signals = listens.signals();
    let to = b.addresses().remove(0);
    drop(b);
    let dial = tokio::spawn(async move { a.dial(&to).await.map(drop) });
    let offer = signals.recv().await.unwrap().1["signal"]["offer"].take();
    let offer = offer["sdp"].as_str().unwrap().to_owned();
    assert!(offer.contains("typ host") && !offer.contains("typ srflx"));
    let mut asked = [0; 128];
    let (_, from) = stun.recv_from(&mut asked).await.unwrap();
    let mut says = vec![1, 1, 0, 12];
    says.extend(&asked[4..20]);
    // The address 192.0.2.7:4660, as it's written there.
    says.extend([
        0,
        0x20,
        0,
        8,
        0,
        1,
        0x33,
        0x26,
        192 ^ 0x21,
        0x12,
        2 ^ 0xa4,
        7 ^ 0x42,
    ]);
    stun.send_to(&says, from).await.unwrap();
    let late = signals.recv().await.unwrap().1["signal"]["candidate"].take();
    let late = late["ice"]["candidate"].as_str().unwrap();
    assert!(late.contains("192.0.2.7 4660 typ srflx"), "{late}");

    // Nothing is left of an attempt that nobody waits for any more.
    let host = offer.split(" typ host").next().unwrap();
    let port: u16 = host.rsplit(' ').next().unwrap().parse().unwrap();
    let free = || std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok();
    assert!(!free());
    dial.abort();
    let closed = async {
        while !free() {
            sleep(Duration::from_millis(20)).await;
        }
    };
    timeout(Duration::from_secs(5), closed).await.unwrap();
    hub.abort();
}

/// Devices that are connected need nobody else to agree on a better way. One
/// that asks without end leaves room for others.
#[tokio::test]
async fn agreed_over_the_connection_there_is() {
    type Said = Arc<Mutex<Vec<(PeerId, PeerId, Value)>>>;
    let (said, all) = (Said::default(), Arc::new(Mutex::new(HashMap::new())));
    let friends = Arc::new(Mutex::new(Vec::new()));
    let device = || {
        let me = Identity::generate().peer_id();
        let config = Config {
            bind: vec!["127.0.0.1:0".parse().unwrap()],
            ..Config::default()
        };
        let rtc = WebRtcTransport::new(me, vec![], config).unwrap();
        let (said, others) = (said.clone(), all.clone());
        let say = move |to, what: Value| {
            said.lock().unwrap().push((me, to, what.clone()));
            let others: MutexGuard<HashMap<PeerId, Arc<Signals>>> = others.lock().unwrap();
            if let Some(to) = others.get(&to) {
                to.heard(me, what, 0);
            }
            Ok(())
        };
        let friends = friends.clone();
        let knows = move |who: &PeerId| friends.lock().unwrap().contains(who);
        let signals = Arc::new(Signals::new(say, knows));
        rtc.agree_over(signals.clone());
        all.lock().unwrap().insert(me, signals);
        (rtc, me)
    };
    let ((a, from), (b, to), (_, loud)) = (device(), device(), device());
    friends.lock().unwrap().extend([from, to, loud]);
    let mut incoming = b.listen().await.unwrap();
    let to_b = a.address_over_signals(&to).unwrap();

    let (out, came) = tokio::join!(a.dial(&to_b), incoming.accept());
    assert!(!out.unwrap().info.relayed && !came.unwrap().info.relayed);

    let mut offer = said.lock().unwrap()[0].2.clone();
    let id = offer["signal"]["offer"]["id"].take();
    let id = id.as_str().unwrap().to_owned();
    for n in 10..99 {
        offer["signal"]["offer"]["id"] = format!("{}{n}", &id[2..]).into();
        all.lock().unwrap()[&to].heard(loud, offer.clone(), 0);
    }
    sleep(Duration::from_millis(100)).await;
    let both = async { tokio::join!(a.dial(&to_b), incoming.accept()) };
    let (out, came) = timeout(Duration::from_secs(2), both).await.unwrap();
    assert!(out.is_ok() && came.is_ok());
    let answer = |s: &&(PeerId, PeerId, Value)| s.1 == loud && s.2["signal"]["answer"].is_object();
    assert_eq!(said.lock().unwrap().iter().filter(answer).count(), 4);

    // Strangers have as much together, however many there are.
    for n in 10..99 {
        offer["signal"]["offer"]["id"] = format!("{}{n}", &id[2..]).into();
        let stranger = Identity::generate().peer_id();
        all.lock().unwrap()[&to].heard(stranger, offer.clone(), 0);
    }
    sleep(Duration::from_millis(100)).await;
    let both = async { tokio::join!(a.dial(&to_b), incoming.accept()) };
    let (out, came) = timeout(Duration::from_secs(2), both).await.unwrap();
    assert!(out.is_ok() && came.is_ok());
    let said = said.lock().unwrap();
    let to_strangers = said.iter().filter(|s| s.2["signal"]["answer"].is_object());
    let to_strangers = to_strangers.filter(|s| ![from, to, loud].contains(&s.1));
    assert_eq!(to_strangers.count(), 4);
}

struct DropFirst {
    rtc: WebRtcTransport,
    dropped: Arc<AtomicBool>,
}

#[async_trait]
impl Transport for DropFirst {
    fn name(&self) -> &'static str {
        self.rtc.name()
    }
    fn schemes(&self) -> Vec<&'static str> {
        self.rtc.schemes()
    }
    async fn listen(&self) -> Result<Box<dyn Listener>> {
        self.rtc.listen().await
    }
    async fn dial(&self, addr: &Address) -> Result<Link> {
        let mut link = self.rtc.dial(addr).await?;
        if !self.dropped.load(Ordering::SeqCst) {
            link.io = Box::new(DropAfter {
                io: Some(link.io),
                remaining: 330_000,
                dropped: self.dropped.clone(),
            });
        }
        Ok(link)
    }
}

struct DropAfter {
    io: Option<Box<dyn AsyncLink>>,
    remaining: usize,
    dropped: Arc<AtomicBool>,
}

impl AsyncRead for DropAfter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.io.as_mut() {
            Some(io) => Pin::new(io).poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for DropAfter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let max = self.remaining.min(bytes.len());
        let Some(io) = self.io.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let n = std::task::ready!(Pin::new(io).poll_write(cx, &bytes[..max]))?;
        self.remaining -= n;
        if self.remaining == 0 {
            self.io.take();
            self.dropped.store(true, Ordering::SeqCst);
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.io.as_mut() {
            Some(io) => Pin::new(io).poll_flush(cx),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.io.as_mut() {
            Some(io) => Pin::new(io).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}
