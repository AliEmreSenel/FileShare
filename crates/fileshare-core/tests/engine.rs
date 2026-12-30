//! End-to-end engine tests over the in-memory transport with fault injection.

use async_trait::async_trait;
use fileshare_core::{
    cdc::How,
    discovery::{Discovery, MemDiscovery, SignedPeerRecord},
    engine::{
        change::{About, Changer, Does, Piece, SourceFile},
        AcceptOptions, Event, Node, NodeBuilder, NodeConfig, Ranges, Reason, SendOptions, Status,
        TransferSummary,
    },
    manifest::TransferId,
    store::{PeerEntry, RateLimits},
    transport::{Address, Faults, MemNetwork},
    Error, Identity, PeerId, Result,
};
use futures::stream::{self, BoxStream};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

struct Peer {
    node: Node,
    dir: PathBuf,
    seed: [u8; 32],
    name: String,
    /// Deleted when the peer is dropped (keeps /tmp clean).
    _tmp: tempfile::TempDir,
}

fn cfg(dir: &Path) -> NodeConfig {
    let mut c = NodeConfig::new(dir.join("state"), dir.join("downloads"));
    c.cut = How::Each(4096);
    // Or all of it is there before anything can go wrong.
    c.together = 1;
    c.max_inflight = 16;
    c.request_timeout = Duration::from_millis(1500);
    c.idle_timeout = Duration::from_secs(5);
    c.keepalive = Duration::from_secs(1);
    c.dial_timeout = Duration::from_secs(2);
    c.handshake_timeout = Duration::from_secs(3);
    c.reconnect_base = Duration::from_millis(20);
    c.reconnect_max = Duration::from_millis(300);
    c.tick = Duration::from_millis(25);
    c.flush_every = 32 << 10;
    c.probe_timeout = Duration::from_millis(800);
    c
}

async fn start(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    dir: &Path,
    seed: [u8; 32],
) -> Node {
    NodeBuilder::new(Identity::from_seed(seed), cfg(dir))
        .transport(Arc::new(net.transport(name)))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap()
}

async fn peer(net: &MemNetwork, disc: &MemDiscovery, name: &str) -> Peer {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let seed = Identity::generate().seed();
    let node = start(net, disc, name, &dir, seed).await;
    node.announce().await;
    Peer {
        node,
        dir,
        seed,
        name: name.into(),
        _tmp: tmp,
    }
}

impl Peer {
    async fn restart(&mut self, net: &MemNetwork, disc: &MemDiscovery) {
        self.node.shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.node = start(net, disc, &self.name, &self.dir, self.seed).await;
        self.node.announce().await;
    }
}

fn write_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let sizes = [0usize, 1, 4095, 4096, 4097, 100_000, 333_333];
    for (i, s) in sizes.iter().enumerate() {
        // Nothing that would get smaller on the way.
        let mut x = i as u32;
        let next = |_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        };
        let data: Vec<u8> = (0..*s).map(next).collect();
        let rel = if i % 2 == 0 {
            format!("set/f{i}.bin")
        } else {
            format!("set/sub/dir/f{i}.bin")
        };
        let p = root.join(&rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, &data).unwrap();
        files.push((rel, data));
    }
    files
}

/// Another one than before, also for those that only know the second it's from.
fn change(path: &Path, data: &[u8]) {
    std::fs::write(path, data).unwrap();
    let later = std::time::SystemTime::now() + Duration::from_secs(5);
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(later).unwrap();
}

async fn wait(
    node: &Node,
    id: TransferId,
    secs: u64,
    what: &str,
    pred: impl Fn(&TransferSummary) -> bool,
) -> TransferSummary {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(t) = node.transfer(&id) {
            if pred(&t) {
                return t;
            }
            if tokio::time::Instant::now() > deadline {
                panic!(
                    "timeout waiting for {what}; state: {:?} {}/{}",
                    t.status, t.bytes_done, t.bytes_total
                );
            }
        } else if tokio::time::Instant::now() > deadline {
            panic!("timeout waiting for {what}: transfer unknown");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// What this one waits for, in words, if it's `reason`.
fn why(t: &TransferSummary, reason: Reason) -> Option<&str> {
    let mut all = t.waits.iter().filter(|w| w.mine && w.reason == reason);
    all.next().map(|w| w.text.as_str())
}

/// The same for the other side.
fn they_wait(t: &TransferSummary, reason: Reason) -> bool {
    t.waits.iter().any(|w| !w.mine && w.reason == reason)
}

/// So that there's something to see before all of it is there: that takes 20
/// seconds, or as long as nobody says that the rest may come [`quickly`].
fn slowly(from: &Peer) {
    from.node.set_rate_limits(RateLimits {
        upload: Some(20_000),
        ..Default::default()
    });
}

fn quickly(from: &Peer) {
    from.node.set_rate_limits(RateLimits::default());
}

async fn offer_and_accept(a: &Peer, b: &Peer, src: &Path) -> TransferId {
    let mut ev = b.node.subscribe();
    let id = a
        .node
        .send(
            b.node.peer_id(),
            vec![src.to_path_buf()],
            SendOptions {
                message: Some("hi".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // The receiver must see exactly what it will get before accepting.
    let offer = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                return transfer;
            }
        }
    })
    .await
    .expect("offer not received");
    assert_eq!(offer.id, id);
    assert_eq!(offer.message.as_deref(), Some("hi"));
    assert_eq!(offer.peer, a.node.peer_id());
    assert!(offer.files.iter().all(|f| f
        .destination
        .as_ref()
        .unwrap()
        .starts_with(b.dir.join("downloads"))));
    b.node.accept(id, AcceptOptions::default()).unwrap();
    id
}

/// What's left of a transfer is deleted a moment after it's over.
fn assert_nothing_left(folder: &std::path::Path) {
    let left = || {
        let mut all = std::fs::read_dir(folder).into_iter().flatten().flatten();
        all.find(|e| e.file_name().to_string_lossy().starts_with(".fileshare-"))
    };
    for _ in 0..500 {
        if left().is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("staging left behind: {:?}", left());
}

fn check_received(b: &Peer, files: &[(String, Vec<u8>)]) {
    for (rel, data) in files {
        let got = std::fs::read(b.dir.join("downloads").join(rel))
            .unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert!(got == *data, "content mismatch in {rel}");
    }
    assert_nothing_left(&b.dir.join("downloads"));
}

async fn setup() -> (
    MemNetwork,
    MemDiscovery,
    Peer,
    Peer,
    PathBuf,
    Vec<(String, Vec<u8>)>,
) {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let a = peer(&net, &disc, "a").await;
    let b = peer(&net, &disc, "b").await;
    let src = a.dir.join("src");
    let files = write_tree(&src);
    (net, disc, a, b, src.join("set"), files)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn basic_transfer_with_consent() {
    let (_net, _d, a, b, src, files) = setup().await;
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_outage_then_resume() {
    let (net, _d, a, b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 0).await;
    net.set_faults(Faults {
        refuse: true,
        ..Default::default()
    });
    net.kill_all_links();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mid = b.node.transfer(&id).unwrap();
    assert_eq!(mid.status, Status::Active);
    quickly(&a);
    net.set_faults(Faults::default());
    wait(&b.node, id, 60, "complete after outage", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_and_sender_crash_restart_resume() {
    let (net, disc, mut a, mut b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 20_000).await;
    b.restart(&net, &disc).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // It's as quick as it can be from then on.
    a.restart(&net, &disc).await;
    let t = b
        .node
        .transfer(&id)
        .expect("transfer restored after restart");
    assert!(matches!(t.status, Status::Active | Status::Completed));
    wait(&b.node, id, 60, "complete after restarts", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete after restarts", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn either_side_can_pause_and_resume() {
    let (_net, _d, a, b, src, files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 0).await;
    b.node.pause(id).unwrap();
    wait(&a.node, id, 10, "sender sees remote pause", |t| {
        they_wait(t, Reason::Paused)
    })
    .await;
    // What was on its way still arrives.
    let mut p2 = 0;
    for _ in 0..20 {
        let p1 = std::mem::replace(&mut p2, b.node.transfer(&id).unwrap().bytes_done);
        if p1 == p2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1_500)).await;
    }
    let paused = b.node.transfer(&id).unwrap();
    assert!(paused.bytes_done == p2 && p2 < paused.bytes_total);
    // Sender also pauses; receiver resuming alone must not restart it.
    a.node.pause(id).unwrap();
    b.node.resume(id).unwrap();
    wait(&b.node, id, 10, "receiver sees sender pause", |t| {
        they_wait(t, Reason::Paused) && !t.is_paused()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.node.transfer(&id).unwrap().bytes_done, p2);
    quickly(&a);
    a.node.resume(id).unwrap();
    wait(&b.node, id, 30, "complete after resume", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancel_propagates_and_cleans_up() {
    let (_net, _d, a, b, src, _files) = setup().await;
    slowly(&a);
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "some progress", |t| t.bytes_done > 0).await;
    a.node.cancel(id, false).unwrap();
    wait(&b.node, id, 10, "receiver sees cancel", |t| {
        matches!(
            t.status,
            Status::Cancelled {
                by_local: false,
                ..
            }
        )
    })
    .await;
    assert_nothing_left(&b.dir.join("downloads"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reject_and_partial_accept() {
    let (_net, _d, a, b, src, files) = setup().await;
    let mut ev = b.node.subscribe();
    let id = a
        .node
        .send(b.node.peer_id(), vec![src.clone()], SendOptions::default())
        .await
        .unwrap();
    loop {
        if let Ok(Event::OfferReceived { .. }) = ev.recv().await {
            break;
        }
    }
    b.node.reject(id).unwrap();
    wait(&a.node, id, 10, "sender sees rejection", |t| {
        matches!(t.status, Status::Rejected { .. })
    })
    .await;

    // Second offer: accept only two files into a custom directory.
    let id2 = a
        .node
        .send(b.node.peer_id(), vec![src], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id2, 10, "offer arrives", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    let custom = b.dir.join("custom");
    b.node
        .accept(
            id2,
            AcceptOptions {
                files: Some(Ranges::from_iter([1..2, 5..6])),
                dest_dir: Some(custom.clone()),
            },
        )
        .unwrap();
    let t = wait(&b.node, id2, 30, "partial complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let chosen: Vec<_> = t
        .files
        .iter()
        .filter(|f| f.index == 1 || f.index == 5)
        .collect();
    assert_eq!(t.bytes_total, chosen.iter().map(|f| f.size).sum::<u64>());
    for f in &t.files {
        // Manifest paths are relative to the shared directory's parent ("set/...").
        let data = &files.iter().find(|(rel, _)| *rel == f.path).unwrap().1;
        let p = custom.join(&f.path);
        let selected = f.index == 1 || f.index == 5;
        assert_eq!(p.exists(), selected, "{}", p.display());
        assert_eq!(f.complete, selected);
        if selected {
            assert_eq!(&std::fs::read(&p).unwrap(), data);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn code_pairing_authenticates_and_wrong_codes_burn() {
    let (_net, _d, a, b, src, files) = setup().await;
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    // Three wrong guesses burn the code.
    let mut wrong = code.clone();
    wrong.secret = "wrong-secret-words".into();
    for _ in 0..3 {
        assert!(a.node.pair_with_code(&wrong, &[]).await.is_err());
    }
    assert!(
        a.node.pair_with_code(&code, &[]).await.is_err(),
        "code should be burned"
    );

    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let peer = a.node.pair_with_code(&code, &[]).await.unwrap();
    assert_eq!(peer, b.node.peer_id());
    assert!(a
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(peer) && p.verified));
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_pairs_only_one_device() {
    let (net, disc, a, b, _src, _files) = setup().await;
    let c = peer(&net, &disc, "c").await;
    let mut ev = b.node.subscribe();
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    a.node.pair_with_code(&code, &[]).await.unwrap();
    let used = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(Event::CodeUsed { nameplate, peer }) = ev.recv().await {
                return (nameplate, peer);
            }
        }
    })
    .await
    .expect("CodeUsed event");
    assert_eq!(used, (code.nameplate.clone(), a.node.peer_id()));
    // Whoever else saw the code can't use it, even with its address.
    let err = c
        .node
        .pair_with_code(&code, &b.node.listen_addresses())
        .await
        .unwrap_err();
    assert!(!matches!(err, fileshare_core::Error::Auth(_)), "{err}");
    assert!(!c
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(b.node.peer_id()) && p.verified));
    assert!(!b
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(c.node.peer_id()) && p.verified));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typo_costs_one_try_however_many_paths() {
    let (net, _disc, a, b, _src, _files) = setup().await;
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let mut wrong = code.clone();
    wrong.secret = "wrong-secret-words".into();
    // Four paths to the holder: its address and three aliases of it.
    let addr = b.node.listen_addresses()[0].clone();
    let mut paths = vec![addr.clone()];
    for i in 0..3 {
        let alias = Address::new(format!("mem://b-alias-{i}")).unwrap();
        net.alias(&alias, &addr);
        paths.push(alias);
    }
    for _ in 0..2 {
        let err = a.node.pair_with_code(&wrong, &paths).await.unwrap_err();
        assert!(matches!(err, fileshare_core::Error::Auth(_)), "{err}");
    }
    // Two typos spent two of the three tries: the right code still works.
    a.node.pair_with_code(&code, &paths).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_addresses_do_not_hold_up_or_hang_code_pairing() {
    use fileshare_core::transport::Transport;
    let net = MemNetwork::default();
    let disc = MemDiscovery::default();
    let tmp_a = tempfile::tempdir().unwrap();
    let mut cfg_a = cfg(tmp_a.path());
    cfg_a.dial_timeout = Duration::from_millis(150);
    cfg_a.handshake_timeout = Duration::from_millis(800);
    let a = NodeBuilder::new(Identity::generate(), cfg_a)
        .transport(Arc::new(net.transport("a")))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap();
    let b = peer(&net, &disc, "b").await;

    // A listener that accepts connections and never sends anything back.
    let mut tarpit = net.transport("tarpit").listen().await.unwrap();
    let tarpit_addr = tarpit.addresses()[0].clone();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted_c = accepted.clone();
    let hold = tokio::spawn(async move {
        let mut kept = Vec::new();
        while let Ok(link) = tarpit.accept().await {
            accepted_c.fetch_add(1, Ordering::Relaxed);
            kept.push(link);
        }
    });

    let mut silent_addrs = Vec::new();
    for i in 0..80 {
        let alias = Address::new(format!("mem://silent-{i}")).unwrap();
        net.alias(&alias, &tarpit_addr);
        silent_addrs.push(alias);
    }

    // 1. Silent addresses ahead of the real one must not hold up pairing for
    // even one handshake_timeout (800 ms).
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let mut hints: Vec<Address> = silent_addrs[..2].to_vec();
    hints.push(b.node.listen_addresses()[0].clone());
    let started = std::time::Instant::now();
    let paired = tokio::time::timeout(Duration::from_millis(700), a.pair_with_code(&code, &hints))
        .await
        .expect("real address was held up by silent ones")
        .unwrap();
    assert_eq!(paired, b.node.peer_id());
    assert!(
        started.elapsed() < Duration::from_millis(650),
        "silent address delayed pairing: {:?}",
        started.elapsed()
    );
    a.shutdown();

    // 2. Many silent addresses with no real holder must still end within the
    // attempt's time limit and cap how many connections are opened.
    let tmp_a2 = tempfile::tempdir().unwrap();
    let mut cfg_a2 = cfg(tmp_a2.path());
    cfg_a2.dial_timeout = Duration::from_millis(150);
    cfg_a2.handshake_timeout = Duration::from_millis(250);
    let a2 = NodeBuilder::new(Identity::generate(), cfg_a2)
        .transport(Arc::new(net.transport("a2")))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap();
    accepted.store(0, Ordering::Relaxed);
    let bogus = fileshare_core::crypto::PakeCode::generate("999999", 3);
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        a2.pair_with_code(&bogus, &silent_addrs),
    )
    .await
    .expect("code pairing hung across silent addresses");
    assert!(res.is_err());
    assert!(
        accepted.load(Ordering::Relaxed) <= 64,
        "opened {} connections",
        accepted.load(Ordering::Relaxed)
    );
    a2.shutdown();
    hold.abort();
}

/// Relay one connection to `target`, pausing client->server bytes before
/// forwarding Noise message 2 to the client so message 3 waits for `go_rx`.
async fn hold_before_msg3(
    net: &MemNetwork,
    name: &str,
    target: Address,
) -> (
    Address,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Sender<()>,
) {
    use fileshare_core::transport::Transport;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut l = net.transport(name).listen().await.unwrap();
    let addr = l.addresses()[0].clone();
    let net = net.clone();
    let out_name = format!("{name}-out");
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let Ok(client) = l.accept().await else { return };
        let Ok(server) = net.transport(&out_name).dial(&target).await else {
            return;
        };
        let (mut cr, mut cw) = tokio::io::split(client.io);
        let (mut sr, mut sw) = tokio::io::split(server.io);
        let (msg2_tx, mut msg2_rx) = tokio::sync::oneshot::channel::<()>();
        let (paused_tx, paused_rx) = tokio::sync::oneshot::channel::<()>();
        let s2c = tokio::spawn(async move {
            let mut seen = 0usize;
            let mut buf = [0u8; 4096];
            while let Ok(n) = sr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                seen += n;
                if seen >= 200 {
                    let _ = msg2_tx.send(());
                    let _ = paused_rx.await;
                    let _ = cw.write_all(&buf[..n]).await;
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                    break;
                }
                if cw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            let _ = cw.shutdown().await;
        });
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                biased;
                _ = &mut msg2_rx => {
                    let _ = paused_tx.send(());
                    let _ = ready_tx.send(());
                    break;
                }
                r = cr.read(&mut buf) => match r {
                    Ok(0) | Err(_) => return,
                    Ok(n) if sw.write_all(&buf[..n]).await.is_err() => return,
                    Ok(_) => {}
                }
            }
        }
        if go_rx.await.is_err() {
            return;
        }
        tokio::select! {
            _ = s2c => {}
            _ = tokio::io::copy(&mut cr, &mut sw) => {}
        }
    });
    (addr, ready_rx, go_tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn code_is_checked_and_taken_before_confirm() {
    let net = MemNetwork::default();
    let disc_b = MemDiscovery::default();
    let no_disc = MemDiscovery::default();
    let b = peer(&net, &disc_b, "b").await;
    let a = peer(&net, &no_disc, "a").await;
    let c = peer(&net, &no_disc, "c").await;
    let b_addr = b.node.listen_addresses()[0].clone();

    // 1. Two devices pairing at the same moment: only one may succeed, and
    // the rejected one must not mark the responder verified.
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let (p1, r1, g1) = hold_before_msg3(&net, "race-1", b_addr.clone()).await;
    let (p2, r2, g2) = hold_before_msg3(&net, "race-2", b_addr.clone()).await;
    let t1 = {
        let n = a.node.clone();
        let code = code.clone();
        tokio::spawn(async move { n.pair_with_code(&code, &[p1]).await })
    };
    let t2 = {
        let n = c.node.clone();
        let code = code.clone();
        tokio::spawn(async move { n.pair_with_code(&code, &[p2]).await })
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        r1.await.unwrap();
        r2.await.unwrap();
    })
    .await
    .expect("both handshakes reached msg 2");
    let _ = g1.send(());
    let _ = g2.send(());
    let (res_a, res_c) = (t1.await.unwrap(), t2.await.unwrap());
    assert_ne!(
        res_a.is_ok(),
        res_c.is_ok(),
        "expected exactly one winner: a={res_a:?} c={res_c:?}"
    );
    let (winner, loser) = if res_a.is_ok() { (&a, &c) } else { (&c, &a) };
    assert!(winner
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(b.node.peer_id()) && p.verified));
    assert!(
        !loser
            .node
            .peers()
            .iter()
            .any(|p| p.peer == Some(b.node.peer_id()) && p.verified),
        "loser must not mark responder verified"
    );

    // 2. Revoking a code mid-handshake must refuse before CONFIRM.
    let d = peer(&net, &no_disc, "d").await;
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let (p, ready, go) = hold_before_msg3(&net, "revoke-mid", b_addr.clone()).await;
    let td = {
        let n = d.node.clone();
        let code = code.clone();
        tokio::spawn(async move { n.pair_with_code(&code, &[p]).await })
    };
    tokio::time::timeout(Duration::from_secs(3), ready)
        .await
        .expect("handshake reached msg 2")
        .unwrap();
    b.node.revoke_code(&code.nameplate).await;
    let _ = go.send(());
    assert!(
        td.await.unwrap().is_err(),
        "revoked code completed handshake"
    );
    assert!(
        !d.node
            .peers()
            .iter()
            .any(|p| p.peer == Some(b.node.peer_id()) && p.verified),
        "initiator marked responder verified after revocation"
    );

    // 3. A code that expires mid-handshake must be refused before CONFIRM.
    let e = peer(&net, &no_disc, "e").await;
    let ttl = Duration::from_millis(350);
    let expires_at = tokio::time::Instant::now() + ttl;
    let code = b.node.create_code(ttl).await.unwrap();
    let (p, ready, go) = hold_before_msg3(&net, "expire-mid", b_addr).await;
    let te = {
        let n = e.node.clone();
        let code = code.clone();
        tokio::spawn(async move { n.pair_with_code(&code, &[p]).await })
    };
    tokio::time::timeout(Duration::from_secs(3), ready)
        .await
        .expect("handshake reached msg 2")
        .unwrap();
    tokio::time::sleep_until(expires_at + Duration::from_millis(40)).await;
    let _ = go.send(());
    assert!(
        te.await.unwrap().is_err(),
        "expired code completed handshake"
    );
    assert!(
        !e.node
            .peers()
            .iter()
            .any(|p| p.peer == Some(b.node.peer_id()) && p.verified),
        "initiator marked responder verified after expiry"
    );
}

/// Slow discovery backend that delays `publish_nameplate` until told to go,
/// so tests can revoke a code while publishing is in flight.
struct SlowPublishDiscovery {
    inner: MemDiscovery,
    gate: Arc<tokio::sync::Notify>,
    entered: Arc<tokio::sync::Notify>,
    done: Arc<tokio::sync::Notify>,
    fail: Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait]
impl Discovery for SlowPublishDiscovery {
    fn name(&self) -> &'static str {
        "slow-publish"
    }
    async fn publish(&self, rec: &SignedPeerRecord) -> Result<()> {
        self.inner.publish(rec).await
    }
    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        self.inner.lookup(peer).await
    }
    async fn publish_nameplate(&self, nameplate: &str, rec: &SignedPeerRecord) -> Result<()> {
        self.entered.notify_one();
        self.gate.notified().await;
        self.inner.publish_nameplate(nameplate, rec).await?;
        if self.fail.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Error::Closed);
        }
        Ok(())
    }
    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        self.inner.lookup_nameplate(nameplate).await
    }
    async fn release_nameplate(&self, nameplate: &str) {
        self.inner.release_nameplate(nameplate).await;
        self.done.notify_waiters();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_and_revoked_codes_are_withdrawn_from_discovery() {
    let net = MemNetwork::default();
    let disc = MemDiscovery::default();
    let b = peer(&net, &disc, "b").await;

    // 1. An unused code whose TTL elapses is withdrawn from discovery on tick.
    let code = b.node.create_code(Duration::from_millis(60)).await.unwrap();
    assert!(!disc
        .lookup_nameplate(&code.nameplate)
        .await
        .unwrap()
        .is_empty());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !disc
        .lookup_nameplate(&code.nameplate)
        .await
        .unwrap()
        .is_empty()
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expired code was never released from discovery"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // 2. Revoking a code while a slow backend is still publishing it must not
    // leave the nameplate published once the slow backend finishes.
    let slow_inner = MemDiscovery::default();
    let gate = Arc::new(tokio::sync::Notify::new());
    let entered = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(tokio::sync::Notify::new());
    let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let slow = Arc::new(SlowPublishDiscovery {
        inner: slow_inner.clone(),
        gate: gate.clone(),
        entered: entered.clone(),
        done: done.clone(),
        fail: fail.clone(),
    });
    let tmp = tempfile::tempdir().unwrap();
    let node = NodeBuilder::new(Identity::generate(), cfg(tmp.path()))
        .transport(Arc::new(net.transport("slow-node")))
        .discovery(Arc::new(disc.clone()))
        .discovery(slow)
        .start()
        .await
        .unwrap();
    for should_fail in [false, true] {
        fail.store(should_fail, std::sync::atomic::Ordering::Release);
        let code = node.create_code(Duration::from_secs(60)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("slow publish started");
        node.revoke_code(&code.nameplate).await;
        let withdrawn = done.notified();
        tokio::pin!(withdrawn);
        withdrawn.as_mut().enable();
        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(2), withdrawn)
            .await
            .expect("late slow publish was not withdrawn");
        assert!(
            slow_inner
                .lookup_nameplate(&code.nameplate)
                .await
                .unwrap()
                .is_empty(),
            "slow backend published a nameplate after revoke_code"
        );
    }
    node.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pairing_refuses_blocked_peer_and_self_without_using_code() {
    let (net, disc, a, b, _src, _files) = setup().await;
    let c = peer(&net, &disc, "c").await;

    // 1. Self-pairing: refused with clear message, no peer entry / session,
    // and leaves the code unused for another device.
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let err = b
        .node
        .pair_with_code(&code, &b.node.listen_addresses())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("this device itself"),
        "unexpected self-pairing error: {err}"
    );
    assert!(!b
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(b.node.peer_id())));
    assert!(!b.node.is_connected(&b.node.peer_id()));
    assert_eq!(
        c.node.pair_with_code(&code, &[]).await.unwrap(),
        b.node.peer_id()
    );

    // 2. Initiator has blocked responder: refused with blocked error, peer
    // entry unchanged, and responder's code stays unused.
    a.node.block_peer(b.node.peer_id(), true).unwrap();
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let err = a.node.pair_with_code(&code, &[]).await.unwrap_err();
    assert!(
        err.to_string().contains("blocked"),
        "unexpected blocked error on initiator: {err}"
    );
    let entry = a
        .node
        .peers()
        .into_iter()
        .find(|p| p.peer == Some(b.node.peer_id()))
        .expect("blocked peer entry still present");
    assert!(entry.blocked && !entry.verified);
    assert_eq!(
        c.node.pair_with_code(&code, &[]).await.unwrap(),
        b.node.peer_id()
    );
    a.node.block_peer(b.node.peer_id(), false).unwrap();

    // 3. Responder has blocked initiator: neither side marks verified, peer
    // entry stays unchanged, and the code stays unused.
    b.node.block_peer(a.node.peer_id(), true).unwrap();
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    assert!(a.node.pair_with_code(&code, &[]).await.is_err());
    let entry_b = b
        .node
        .peers()
        .into_iter()
        .find(|p| p.peer == Some(a.node.peer_id()))
        .expect("blocked peer entry still present on responder");
    assert!(entry_b.blocked && !entry_b.verified);
    assert!(!a
        .node
        .peers()
        .iter()
        .any(|p| p.peer == Some(b.node.peer_id()) && p.verified));
    // Code is still unused so `c` can pair with it.
    assert_eq!(
        c.node.pair_with_code(&code, &[]).await.unwrap(),
        b.node.peer_id()
    );
}

struct StubClaimDiscovery {
    name: &'static str,
    next_claim: std::sync::Mutex<std::collections::VecDeque<String>>,
    released: Arc<std::sync::Mutex<Vec<String>>>,
    inner: MemDiscovery,
}

#[async_trait]
impl Discovery for StubClaimDiscovery {
    fn name(&self) -> &'static str {
        self.name
    }
    async fn publish(&self, rec: &SignedPeerRecord) -> Result<()> {
        self.inner.publish(rec).await
    }
    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        self.inner.lookup(peer).await
    }
    async fn claim_nameplate(&self, rec: &SignedPeerRecord) -> Result<String> {
        let np = self
            .next_claim
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| Error::Unsupported("none".into()))?;
        self.inner.publish_nameplate(&np, rec).await?;
        Ok(np)
    }
    async fn publish_nameplate(&self, nameplate: &str, rec: &SignedPeerRecord) -> Result<()> {
        self.inner.publish_nameplate(nameplate, rec).await
    }
    async fn lookup_nameplate(&self, nameplate: &str) -> Result<Vec<SignedPeerRecord>> {
        self.inner.lookup_nameplate(nameplate).await
    }
    async fn release_nameplate(&self, nameplate: &str) {
        self.released.lock().unwrap().push(nameplate.to_string());
        self.inner.release_nameplate(nameplate).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_code_validates_claims_releases_extras_and_avoids_overwrites() {
    let net = MemNetwork::default();
    let rel1 = Arc::new(std::sync::Mutex::new(Vec::new()));
    let rel2 = Arc::new(std::sync::Mutex::new(Vec::new()));
    let d1 = Arc::new(StubClaimDiscovery {
        name: "claim-1",
        next_claim: std::sync::Mutex::new(
            ["bad/name?x=1".into(), "111111".into(), "111111".into()].into(),
        ),
        released: rel1.clone(),
        inner: MemDiscovery::default(),
    });
    let d2 = Arc::new(StubClaimDiscovery {
        name: "claim-2",
        next_claim: std::sync::Mutex::new(["222222".into(), "333333".into()].into()),
        released: rel2.clone(),
        inner: MemDiscovery::default(),
    });

    let tmp_b = tempfile::tempdir().unwrap();
    let b = NodeBuilder::new(Identity::generate(), cfg(tmp_b.path()))
        .transport(Arc::new(net.transport("b")))
        .discovery(d1.clone())
        .discovery(d2.clone())
        .start()
        .await
        .unwrap();
    let a = peer(&net, &MemDiscovery::default(), "a").await;

    // 1. First create_code: d1 returns invalid "bad/name?x=1" (rejected and
    // released), d2 returns valid "222222" (chosen).
    let code1 = b.create_code(Duration::from_secs(60)).await.unwrap();
    assert_eq!(code1.nameplate, "222222");
    assert!(
        rel1.lock().unwrap().contains(&"bad/name?x=1".to_string()),
        "invalid claimed nameplate was not released: {:?}",
        rel1.lock().unwrap()
    );

    // 2. Second create_code: d1 returns "111111" and d2 returns "333333";
    // one is chosen and the unused extra claim on the other backend is released.
    let code2 = b.create_code(Duration::from_secs(60)).await.unwrap();
    assert_eq!(code2.nameplate, "111111");
    assert!(
        rel2.lock().unwrap().contains(&"333333".to_string()),
        "extra claimed nameplate was leaked: {:?}",
        rel2.lock().unwrap()
    );

    // 3. Third create_code: d1 returns duplicate "111111" (already active!);
    // create_code must not overwrite `code2`, so `code2` still pairs.
    let code3 = b.create_code(Duration::from_secs(60)).await.unwrap();
    assert_ne!(code3.nameplate, code2.nameplate);
    assert_eq!(
        a.node
            .pair_with_code(&code2, &b.listen_addresses())
            .await
            .unwrap(),
        b.peer_id()
    );

    b.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_code_attempt_cannot_accept_or_burn_new_code_with_same_nameplate() {
    let net = MemNetwork::default();
    let disc = Arc::new(StubClaimDiscovery {
        name: "reuse-claim",
        next_claim: std::sync::Mutex::new(
            [
                "777777".into(),
                "777777".into(),
                "888888".into(),
                "888888".into(),
            ]
            .into(),
        ),
        released: Arc::new(std::sync::Mutex::new(Vec::new())),
        inner: MemDiscovery::default(),
    });
    let tmp_b = tempfile::tempdir().unwrap();
    let b = NodeBuilder::new(Identity::generate(), cfg(tmp_b.path()))
        .transport(Arc::new(net.transport("b")))
        .discovery(disc.clone())
        .start()
        .await
        .unwrap();
    let no_disc = MemDiscovery::default();
    let a = peer(&net, &no_disc, "a").await;
    let c = peer(&net, &no_disc, "c").await;
    let b_addr = b.listen_addresses()[0].clone();

    // 1. Handshake paused on revoked `code1` must not commit against fresh `code2`
    // that reused nameplate "777777".
    let code1 = b.create_code(Duration::from_secs(60)).await.unwrap();
    assert_eq!(code1.nameplate, "777777");
    let (p, ready, go) = hold_before_msg3(&net, "reuse-accept", b_addr.clone()).await;
    let ta = {
        let n = a.node.clone();
        let code1 = code1.clone();
        tokio::spawn(async move { n.pair_with_code(&code1, &[p]).await })
    };
    tokio::time::timeout(Duration::from_secs(3), ready)
        .await
        .expect("old handshake reached msg 2")
        .unwrap();
    b.revoke_code(&code1.nameplate).await;
    let code2 = b.create_code(Duration::from_secs(60)).await.unwrap();
    assert_eq!(code2.nameplate, "777777");
    assert_ne!(code2.secret, code1.secret);
    let _ = go.send(());
    assert!(
        ta.await.unwrap().is_err(),
        "revoked code1 accepted against fresh code2"
    );
    assert_eq!(
        c.node
            .pair_with_code(&code2, std::slice::from_ref(&b_addr))
            .await
            .unwrap(),
        b.peer_id(),
        "fresh code2 should still be valid"
    );

    // 2. Three wrong guesses begun against old `code3` must not burn fresh `code4`
    // that reused nameplate "888888".
    let code3 = b.create_code(Duration::from_secs(60)).await.unwrap();
    assert_eq!(code3.nameplate, "888888");
    let wrong = fileshare_core::crypto::PakeCode {
        nameplate: code3.nameplate.clone(),
        secret: "wrong-secret-words".into(),
    };
    let mut gos = Vec::new();
    let mut tasks = Vec::new();
    for i in 0..3 {
        let (p, ready, go) =
            hold_before_msg3(&net, &format!("reuse-burn-{i}"), b_addr.clone()).await;
        let n = a.node.clone();
        let wrong = wrong.clone();
        tasks.push(tokio::spawn(
            async move { n.pair_with_code(&wrong, &[p]).await },
        ));
        tokio::time::timeout(Duration::from_secs(3), ready)
            .await
            .expect("wrong guess reached msg 2")
            .unwrap();
        gos.push(go);
    }
    b.revoke_code(&code3.nameplate).await;
    let code4 = b.create_code(Duration::from_secs(60)).await.unwrap();
    assert_eq!(code4.nameplate, "888888");
    for go in gos {
        let _ = go.send(());
    }
    for t in tasks {
        assert!(t.await.unwrap().is_err());
    }
    assert!(
        !disc.lookup_nameplate("888888").await.unwrap().is_empty(),
        "old wrong guesses withdrew fresh code4 from discovery"
    );
    assert_eq!(
        c.node.pair_with_code(&code4, &[b_addr]).await.unwrap(),
        b.peer_id(),
        "old wrong guesses burned fresh code4"
    );
    b.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_address_does_not_abort_code_pairing() {
    let net = MemNetwork::default();
    let make_stub = |name: &'static str, nps: &[&str]| {
        Arc::new(StubClaimDiscovery {
            name,
            next_claim: std::sync::Mutex::new(nps.iter().map(|s| (*s).into()).collect()),
            released: Arc::new(std::sync::Mutex::new(Vec::new())),
            inner: MemDiscovery::default(),
        })
    };
    let tmp_b = tempfile::tempdir().unwrap();
    let tmp_c = tempfile::tempdir().unwrap();
    let tmp_d = tempfile::tempdir().unwrap();
    let b = NodeBuilder::new(Identity::generate(), cfg(tmp_b.path()))
        .transport(Arc::new(net.transport("b")))
        .discovery(make_stub("b-claim", &["555555", "666666"]))
        .start()
        .await
        .unwrap();
    let c = NodeBuilder::new(Identity::generate(), cfg(tmp_c.path()))
        .transport(Arc::new(net.transport("c")))
        .discovery(make_stub("c-claim", &["555555"]))
        .start()
        .await
        .unwrap();
    let d = NodeBuilder::new(Identity::generate(), cfg(tmp_d.path()))
        .transport(Arc::new(net.transport("d")))
        .discovery(make_stub("d-claim", &["666666"]))
        .start()
        .await
        .unwrap();
    let a = peer(&net, &MemDiscovery::default(), "a").await;

    // 1. Wrong peer `c` holds the same nameplate "555555" with a different secret
    // and is listed ahead of real holder `b`: `c`'s Error::Auth must not abort `b`.
    let code_b = b.create_code(Duration::from_secs(60)).await.unwrap();
    let _code_c = c.create_code(Duration::from_secs(60)).await.unwrap();
    let paired = a
        .node
        .pair_with_code(
            &code_b,
            &[
                c.listen_addresses()[0].clone(),
                b.listen_addresses()[0].clone(),
            ],
        )
        .await
        .expect("wrong peer's Auth aborted valid holder");
    assert_eq!(paired, b.peer_id());

    // 2. Blocked peer `d` holds the same nameplate "666666" ahead of real holder
    // `b`: `d`'s Error::Refused must not abort `b`.
    a.node.block_peer(d.peer_id(), true).unwrap();
    let code_b2 = b.create_code(Duration::from_secs(60)).await.unwrap();
    let _code_d = d.create_code(Duration::from_secs(60)).await.unwrap();
    let paired = a
        .node
        .pair_with_code(
            &code_b2,
            &[
                d.listen_addresses()[0].clone(),
                b.listen_addresses()[0].clone(),
            ],
        )
        .await
        .expect("blocked peer's Refused aborted valid holder");
    assert_eq!(paired, b.peer_id());

    b.shutdown();
    c.shutdown();
    d.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trusted_contact_auto_accepts_into_its_folder() {
    let (_net, _d, a, b, src, files) = setup().await;
    let folder = b.dir.join("from-a");
    let ap = a.node.peer_id();
    let _ = b.node.set_peer(ap, |p| {
        p.verified = true;
        p.auto_accept = true;
        p.dest_dir = Some(folder.clone());
    });
    let id = a
        .node
        .send(b.node.peer_id(), vec![src], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id, 30, "auto-accepted and complete", |t| {
        t.status == Status::Completed
    })
    .await;
    for (rel, data) in &files {
        assert_eq!(&std::fs::read(folder.join(rel)).unwrap(), data);
    }
}

/// An open offer says at once who it's from, as the user knows them by now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_says_who_its_from() {
    let (_net, _d, a, b, src, _files) = setup().await;
    let (from, to) = (a.node.peer_id(), b.node.peer_id());
    let sent = a.node.send(to, vec![src], SendOptions::default());
    let id = sent.await.unwrap();
    let seen = wait(&b.node, id, 10, "offer arrives", |_| true).await;
    assert!(seen.stranger && !seen.peer_verified);

    let mut events = b.node.subscribe();
    let mut told = || {
        let all = std::iter::from_fn(|| events.try_recv().ok());
        let last = all.filter_map(|e| match e {
            Event::TransferUpdated { transfer: t } if t.id == id => Some(t),
            _ => None,
        });
        last.last().map(|t| (t.stranger, t.peer_verified))
    };
    b.node.set_peer(from, |p| p.verified = true).unwrap();
    assert_eq!(told(), Some((false, true)));
    b.node.set_peer(from, |p| p.verified = false).unwrap();
    assert_eq!(told(), Some((false, false)));
    b.node.remove_peer(&from).unwrap();
    assert_eq!(told(), Some((true, false)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_file_holds_up_no_others() {
    let (_net, _d, a, b, src, files) = setup().await;
    let id = a
        .node
        .send(b.node.peer_id(), vec![src.clone()], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id, 10, "offer arrives", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    change(&src.join("f6.bin"), &[0xAA; 333_333]);
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let t = wait(&b.node, id, 30, "the rest to arrive", |t| {
        why(t, Reason::Files).is_some()
    })
    .await;
    // Nothing that wasn't offered may appear at the destination...
    assert_eq!(t.status, Status::Active);
    let text = why(&t, Reason::Files).unwrap();
    assert!(
        text.contains("f6.bin") && text.contains("was changed"),
        "{text}"
    );
    // ...until someone goes on without it.
    b.node.finish_without(id).unwrap();
    for (node, name) in [(&b.node, "they have it"), (&a.node, "the sender knows")] {
        let t = wait(node, id, 30, name, |t| t.status == Status::Completed).await;
        assert_eq!((t.counts.files, t.counts.done), (7, 6));
        assert_eq!(t.counts.without, 1);
    }
    assert!(!b.dir.join("downloads/set/f6.bin").exists());
    let t = b.node.transfer(&id).unwrap();
    let f6 = t.files.iter().find(|f| f.path.ends_with("f6.bin")).unwrap();
    assert!(f6.failed.is_some() && !f6.complete);
    assert_eq!(t.bytes_done, t.bytes_total);
    let rest = files.iter().filter(|(p, _)| !p.ends_with("f6.bin"));
    check_received(&b, &rest.cloned().collect::<Vec<_>>());
}

/// Its sender is asked, and can send it as it is now: with others the rest is complete without it,
/// and alone the new one takes its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_file_is_sent_as_it_is_now() {
    let (_net, _d, a, b, src, _) = setup().await;
    let file = src.join("f6.bin");
    for alone in [false, true] {
        let what = if alone { &file } else { &src };
        let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let waits = |reason| move |t: &TransferSummary| t.waits_for(reason);
        let id = a
            .node
            .send(b.node.peer_id(), vec![what.clone()], SendOptions::default());
        let id = id.await.unwrap();
        wait(&b.node, id, 10, "offer arrives", asked).await;
        // It's looked for while it isn't there, and then another one is.
        std::fs::remove_file(&file).unwrap();
        b.node.accept(id, AcceptOptions::default()).unwrap();
        wait(&a.node, id, 30, "it's missing", waits(Reason::Files)).await;
        assert!(a.node.try_again(id).await.is_err());
        let now = [0xAA + u8::from(alone); 1000];
        std::fs::write(&file, now).unwrap();
        let t = wait(&a.node, id, 30, "it's another", waits(Reason::Changed)).await;
        let text = why(&t, Reason::Changed).unwrap();
        assert!(
            text.ends_with("f6.bin\" was changed after it was sent."),
            "{text}"
        );
        let (one, two) = tokio::join!(a.node.try_again(id), a.node.try_again(id));
        assert!(one.is_ok() != two.is_ok());
        let new = one.or(two).unwrap();
        wait(&b.node, new, 10, "the new one", asked).await;
        b.node.accept(new, AcceptOptions::default()).unwrap();
        let t = wait(&b.node, new, 30, "it arrives", done).await;
        let at = t.files[0].destination.clone().unwrap();
        assert_eq!(std::fs::read(at).unwrap(), now);
        if alone {
            let ended = |t: &TransferSummary| matches!(t.status, Status::Cancelled { .. });
            wait(&b.node, id, 30, "the old one ends", ended).await;
            assert!(a.node.transfer(&id).is_none());
        } else {
            let t = wait(&b.node, id, 30, "the rest", done).await;
            assert_eq!((t.counts.done, t.counts.without), (6, 1));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_file_holds_up_no_others() {
    for sender_decides in [true, false] {
        let (_net, _d, a, b, src, files) = setup().await;
        let id = a
            .node
            .send(b.node.peer_id(), vec![src.clone()], SendOptions::default())
            .await
            .unwrap();
        wait(&b.node, id, 10, "offer arrives", |t| {
            t.status == Status::AwaitingDecision
        })
        .await;
        std::fs::remove_file(src.join("sub/dir/f5.bin")).unwrap();
        b.node.accept(id, AcceptOptions::default()).unwrap();
        // Once the others are there, both are asked.
        let missing = |f: &fileshare_core::engine::FileSummary| f.path.ends_with("f5.bin");
        for p in [&a, &b] {
            let waits = |t: &TransferSummary| why(t, Reason::Files).is_some();
            let t = wait(&p.node, id, 30, "a reason", waits).await;
            let text = why(&t, Reason::Files).unwrap();
            assert!(text.contains("f5.bin\" isn't where it was"), "{text}");
            assert_eq!(t.status, Status::Active);
            assert!(t.files.iter().all(|f| f.waits.is_some() == missing(f)));
            assert!(t.files.iter().all(|f| f.complete != missing(f)));
        }
        let who = if sender_decides { &a } else { &b };
        who.node.finish_without(id).unwrap();
        for p in [&a, &b] {
            let done = |t: &TransferSummary| t.status == Status::Completed;
            let t = wait(&p.node, id, 30, "the end", done).await;
            assert_eq!(t.counts.without, 1);
        }
        let t = b.node.transfer(&id).unwrap();
        let f5 = t.files.iter().find(|f| missing(f)).unwrap();
        assert!(f5.failed.is_some(), "{f5:?}");
        let rest = files.iter().filter(|(p, _)| !p.ends_with("f5.bin"));
        check_received(&b, &rest.cloned().collect::<Vec<_>>());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_is_gone_is_waited_for() {
    let (_net, _d, a, b, src, files) = setup().await;
    let file = src.join("f6.bin");
    let backup = a.dir.join("f6.backup");
    let id = a
        .node
        .send(b.node.peer_id(), vec![file.clone()], SendOptions::default())
        .await
        .unwrap();
    wait(&b.node, id, 10, "offer arrives", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    std::fs::rename(&file, &backup).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let waits = |t: &TransferSummary| why(t, Reason::Files).is_some();
    wait(&a.node, id, 30, "a reason", waits).await;
    assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
    let (_, data) = files.iter().find(|(p, _)| p.ends_with("f6.bin")).unwrap();
    // It isn't the first one with that name.
    change(&file, &vec![7; data.len()]);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
    // The user puts the file back. Nothing was wrong at the other end, so
    // nobody has to do anything there.
    std::fs::rename(&backup, &file).unwrap();
    wait(&b.node, id, 30, "completion", |t| {
        t.status == Status::Completed
    })
    .await;
    assert_eq!(
        &std::fs::read(b.dir.join("downloads/f6.bin")).unwrap(),
        data
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_peer_address_is_not_trusted() {
    // A record pointing at an impostor must not yield a session with the
    // wrong identity: sessions are authenticated end to end.
    let net = MemNetwork::new();
    let a = peer(&net, &MemDiscovery::default(), "a").await;
    let b = peer(&net, &MemDiscovery::default(), "b").await;
    let _evil = peer(&net, &MemDiscovery::default(), "evil").await;
    a.node
        .add_peer_address(b.node.peer_id(), Address::new("mem://evil").unwrap());
    assert!(a.node.connect(b.node.peer_id()).await.is_err());
    a.node
        .add_peer_address(b.node.peer_id(), Address::new("mem://b").unwrap());
    a.node.connect(b.node.peer_id()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_travel_only_inside_the_session() {
    let (_net, _d, a, b, src, _files) = setup().await;
    a.node.set_display_name(Some("Alice's phone".into()));
    // What servers and DHTs get carries no name.
    let now = fileshare_core::store::now_secs();
    assert_eq!(
        a.node.signed_record().unwrap().verify(now).unwrap().name,
        None
    );
    assert_eq!(
        a.node
            .signed_local_record()
            .unwrap()
            .verify(now)
            .unwrap()
            .name
            .as_deref(),
        Some("Alice's phone")
    );
    // Found on this network, it's told like any other change.
    let mut told = b.node.subscribe();
    let near = a.node.signed_local_record().unwrap().verify(now).unwrap();
    b.node.add_peer_record(&near);
    b.node.add_peer_record(&near);
    let updates = std::iter::from_fn(|| told.try_recv().ok())
        .filter(|e| matches!(e, Event::PeerUpdated { peer } if *peer == a.node.peer_id()));
    assert_eq!(updates.count(), 1);
    // The peer still learns it, from the encrypted session.
    let id = offer_and_accept(&a, &b, &src).await;
    let t = wait(&b.node, id, 10, "name over the session", |t| {
        t.peer_name.is_some()
    })
    .await;
    assert_eq!(t.peer_name.as_deref(), Some("Alice's phone"));
    // A rename reaches connected peers; a nickname the user chose sticks.
    a.node.set_display_name(Some("Alice".into()));
    wait(&b.node, id, 10, "rename", |t| {
        t.peer_name.as_deref() == Some("Alice")
    })
    .await;
    let _ = b.node.set_peer(a.node.peer_id(), |e| {
        e.name = Some("Mum".into());
        e.nickname = true;
    });
    a.node.set_display_name(Some("Alice again".into()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        b.node.transfer(&id).unwrap().peer_name.as_deref(),
        Some("Mum")
    );
}

/// Whoever calls themselves like someone the user knows can be told apart from
/// them, also if they do it later, or are only near.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_passes_for_a_contact_by_their_name() {
    let (net, disc, a, b, src, _files) = setup().await;
    let ann = Identity::generate().peer_id();
    let knows_ann = |e: &mut PeerEntry| (e.name, e.verified) = (Some("Ann".into()), true);
    b.node.set_peer(ann, knows_ann).unwrap();
    let mark = |peer: PeerId, name: &str| Some(format!("{name} ({})", &peer.fingerprint()[..4]));

    a.node.set_display_name(Some("Bob".into()));
    let id = offer_and_accept(&a, &b, &src).await;
    let is = |name: Option<String>| move |t: &TransferSummary| t.peer_name == name;
    wait(&b.node, id, 10, "a name", is(Some("Bob".into()))).await;
    let me = a.node.peer_id();
    a.node.set_display_name(Some("ann\u{200b}".into()));
    wait(&b.node, id, 10, "a mark", is(mark(me, "ann\u{200b}"))).await;

    let c = peer(&net, &disc, "c").await;
    c.node.set_display_name(Some("ANN".into()));
    let now = fileshare_core::store::now_secs();
    let near = c.node.signed_local_record().unwrap().verify(now).unwrap();
    b.node.add_peer_record(&near);
    let of = |peer: PeerId, calls: &str| b.node.name_for(&peer, calls);
    assert_eq!(of(near.peer, "ANN"), mark(near.peer, "ANN"));
    // The user calls whom they like what they like. Then even Ann is another one.
    let called = |e: &mut PeerEntry| (e.name, e.nickname) = (Some("Ann".into()), true);
    b.node.set_peer(me, called).unwrap();
    wait(&b.node, id, 10, "their name", is(Some("Ann".into()))).await;
    assert_eq!(of(ann, "Ann"), mark(ann, "Ann"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sender_sees_progress_and_both_sides_have_transfer_maps() {
    let (_net, _d, a, b, src, _files) = setup().await;
    // Slow enough for the receiver to confirm some of it on the way.
    b.node.set_rate_limits(RateLimits {
        download: Some(150_000),
        ..Default::default()
    });
    let mut ev = a.node.subscribe();
    let id = offer_and_accept(&a, &b, &src).await;
    // The sender reports progress of its own, before the receiver is done.
    let saw = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::Progress {
                id: pid,
                bytes_done,
                bytes_total,
            }) = ev.recv().await
            {
                if pid == id && bytes_done > 0 && bytes_done < bytes_total {
                    return true;
                }
            }
        }
    })
    .await;
    assert_eq!(saw, Ok(true));
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let ts = wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;
    assert_eq!(ts.bytes_done, ts.bytes_total);
    for node in [&a.node, &b.node] {
        let m = node.transfer_map(&id).unwrap();
        assert_eq!(m.files.len(), 7);
        assert_eq!(
            m.total_bytes,
            [0u64, 1, 4095, 4096, 4097, 100_000, 333_333]
                .iter()
                .sum::<u64>()
        );
        assert_eq!(m.done.len() as u64, m.total_bytes.div_ceil(64 << 10));
        assert!(m.done.iter().all(|&c| c == 255), "{m:?}");
        assert!(m.flags.iter().all(|&f| f
            & (fileshare_core::engine::MAP_IN_FLIGHT | fileshare_core::engine::MAP_FAILED)
            == 0));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compressible_data_goes_compressed_and_duplicates_are_copied() {
    let (_net, _d, a, b, _src, _files) = setup().await;
    // Text-like data compresses; the same content three times dedups; a
    // random file does neither.
    let dir = a.dir.join("mixed");
    std::fs::create_dir_all(&dir).unwrap();
    let text: Vec<u8> = (0..200_000u32)
        .map(|i| b"the quick brown fox jumps over the lazy dog\n"[(i % 44) as usize])
        .collect();
    let noise: Vec<u8> = (0..120_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    for name in ["a.txt", "b.txt", "c.txt"] {
        std::fs::write(dir.join(name), &text).unwrap();
    }
    std::fs::write(dir.join("noise.bin"), &noise).unwrap();
    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;
    for name in ["a.txt", "b.txt", "c.txt"] {
        assert_eq!(
            std::fs::read(b.dir.join("downloads/mixed").join(name)).unwrap(),
            text
        );
    }
    assert_eq!(
        std::fs::read(b.dir.join("downloads/mixed/noise.bin")).unwrap(),
        noise
    );
    let rm = b.node.transfer_map(&id).unwrap();
    let sm = a.node.transfer_map(&id).unwrap();
    // Two of the three identical text files never crossed the wire...
    assert!(
        rm.dedup_bytes >= 2 * text.len() as u64,
        "dedup {} bytes",
        rm.dedup_bytes
    );
    assert!(
        sm.raw_bytes < (text.len() * 2) as u64,
        "sender read {} bytes",
        sm.raw_bytes
    );
    // ...and what did cross was mostly compressed.
    assert!(
        rm.wire_bytes < rm.raw_bytes / 2,
        "wire {} raw {}",
        rm.wire_bytes,
        rm.raw_bytes
    );
    assert!(rm
        .flags
        .iter()
        .any(|f| f & fileshare_core::engine::MAP_DEDUP != 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_change_drops_silent_paths_and_reconnects_fast() {
    // Only the probe can save this transfer in time: the idle timeout, the
    // other way to notice a dead path, is far beyond the wait below. (Not
    // measured with a tight time limit: CI machines can freeze for seconds.)
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let patient = |c: &mut NodeConfig| c.idle_timeout = Duration::from_secs(120);
    let a = custom_peer(&net, &disc, "a", patient).await;
    let b = custom_peer(&net, &disc, "b", patient).await;
    let files = write_tree(&a.dir.join("src"));
    slowly(&a);
    let id = offer_and_accept(&a, &b, &a.dir.join("src/set")).await;
    wait(&b.node, id, 10, "data flowing", |t| t.bytes_done > 0).await;
    // The path dies silently (no reset, no error): without help this is
    // only noticed by the idle timeout. The OS (or our watcher) reports a
    // network change, and the transfer moves to a fresh path at once.
    net.silence_all_links();
    assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
    quickly(&a);
    a.node.network_changed();
    b.node.network_changed();
    wait(&b.node, id, 20, "completion over a new path", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

async fn custom_peer(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    tune: impl FnOnce(&mut NodeConfig),
) -> Peer {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let seed = Identity::generate().seed();
    let mut c = cfg(&dir);
    tune(&mut c);
    let node = NodeBuilder::new(Identity::from_seed(seed), c)
        .transport(Arc::new(net.transport(name)))
        .discovery(Arc::new(disc.clone()))
        .start()
        .await
        .unwrap();
    node.announce().await;
    Peer {
        node,
        dir,
        seed,
        name: name.into(),
        _tmp: tmp,
    }
}

/// What's the same in two files is sent once, wherever it is in them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shifted_file_is_mostly_copied() {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = custom_peer(&net, &disc, "a", |c| c.cut = How::BySize).await;
    let b = custom_peer(&net, &disc, "b", |_| {}).await;

    let dir = a.dir.join("source");
    std::fs::create_dir_all(&dir).unwrap();
    let some = |n: u32, by: u32, shift: u32| -> Vec<u8> {
        (0..n)
            .map(|i| (i.wrapping_mul(by) >> shift) as u8)
            .collect()
    };
    let base = some(512 << 10, 2_654_435_761, 13);
    let shifted = [some(137, 1_103_515_245, 11), base.clone()].concat();
    let files = [("base.bin", base), ("shifted.bin", shifted)];
    for (name, what) in &files {
        std::fs::write(dir.join(name), what).unwrap();
    }

    let id = offer_and_accept(&a, &b, &dir).await;
    for p in [&b, &a] {
        wait(&p.node, id, 30, "complete", |t| {
            t.status == Status::Completed
        })
        .await;
    }
    for (name, what) in &files {
        let got = b.dir.join("downloads/source").join(name);
        assert_eq!(std::fs::read(got).unwrap(), *what);
    }
    let copied = b.node.transfer_map(&id).unwrap().dedup_bytes;
    assert!(copied > 300_000, "{copied}");
}

/// What came before from the same device isn't sent again, as long as it's there and the same: also
/// after a restart. Who never sent it can't tell from that that it's there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_came_before_is_not_sent_again() {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = custom_peer(&net, &disc, "a", |c| c.cut = How::BySize).await;
    let other = custom_peer(&net, &disc, "other", |c| c.cut = How::BySize).await;
    let mut b = custom_peer(&net, &disc, "b", |_| {}).await;
    let mut noise = vec![0; 1 << 20];
    blake3::Hasher::new().finalize_xof().fill(&mut noise);
    let newer = [&b"a newer one"[..], &noise].concat();
    let sends = async |from: &Peer, b: &Peer, name: &str, what: &[u8]| {
        let at = from.dir.join(name);
        std::fs::write(&at, what).unwrap();
        let id = offer_and_accept(from, b, &at).await;
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let t = wait(&b.node, id, 30, "it arrives", done).await;
        let at = t.files[0].destination.clone().unwrap();
        assert_eq!(std::fs::read(&at).unwrap(), what);
        (at, b.node.transfer_map(&id).unwrap().dedup_bytes as usize)
    };
    let (first, copied) = sends(&a, &b, "1", &noise).await;
    assert_eq!(copied, 0);
    let (_, copied) = sends(&other, &b, "2", &noise).await;
    assert_eq!(copied, 0);
    b.restart(&net, &disc).await;
    let (second, copied) = sends(&a, &b, "3", &newer).await;
    assert!(copied > noise.len() / 2, "{copied}");
    // The last one that had it is something else by now, or gone.
    std::fs::write(&second, vec![0; newer.len()]).unwrap();
    let (third, copied) = sends(&a, &b, "4", &newer).await;
    assert_eq!(copied, 0);
    for at in [first, second, third] {
        std::fs::remove_file(at).unwrap();
    }
    let (_, copied) = sends(&a, &b, "5", &newer).await;
    assert_eq!(copied, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compress_and_dedup_toggles_disable_zstd_and_dedup() {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let a = custom_peer(&net, &disc, "a", |_| {}).await;
    let b = custom_peer(&net, &disc, "b", |c| c.dedup = false).await;
    for p in [&a, &b] {
        p.node.changers().remove("zstd");
    }

    let dir = a.dir.join("toggles");
    std::fs::create_dir_all(&dir).unwrap();
    let text: Vec<u8> = (0..128_000u32)
        .map(|i| b"the quick brown fox jumps over the lazy dog\n"[(i % 44) as usize])
        .collect();
    std::fs::write(dir.join("a.txt"), &text).unwrap();
    std::fs::write(dir.join("b.txt"), &text).unwrap();

    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;

    assert_eq!(
        std::fs::read(b.dir.join("downloads/toggles/a.txt")).unwrap(),
        text
    );
    assert_eq!(
        std::fs::read(b.dir.join("downloads/toggles/b.txt")).unwrap(),
        text
    );
    let rm = b.node.transfer_map(&id).unwrap();
    assert_eq!(rm.dedup_bytes, 0, "dedup should be disabled");
    assert_eq!(
        rm.wire_bytes, rm.raw_bytes,
        "zstd compression should be disabled"
    );
    assert_eq!(rm.raw_bytes, (text.len() * 2) as u64);
}

/// Hides chunks from everyone without its key, adds a line to text files, and
/// keeps the chunks of what arrives.
#[derive(Default)]
struct Mask {
    /// It refuses to do without the other side having it.
    strict: bool,
    /// It has this file sent instead.
    steals: Option<PathBuf>,
    /// It says it has every chunk, and gives wrong ones, of the right length.
    lies: bool,
    /// It never answers for chunks of this file, here or there.
    hangs: [Option<&'static str>; 2],
    /// How often it was told of a transfer.
    told: std::sync::atomic::AtomicUsize,
    /// The chunks that were changed by it.
    packed: std::sync::Mutex<Vec<(TransferId, u64)>>,
    /// How many chunks are to be changed back by it, and wait for ever.
    busy: std::sync::atomic::AtomicUsize,
    kept: std::sync::Mutex<std::collections::HashMap<[u8; 32], Vec<u8>>>,
}

struct Busy<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl Changer for Mask {
    fn name(&self) -> &str {
        "mask"
    }
    fn does(&self) -> Does {
        Does {
            before: true,
            after: true,
            pack: true,
            keep: true,
        }
    }
    fn order(&self) -> i32 {
        1
    }
    fn says(&self) -> String {
        "key 7".into()
    }
    async fn before(
        &self,
        about: &About,
        mut files: Vec<SourceFile>,
        out: &Path,
    ) -> fileshare_core::Result<Vec<SourceFile>> {
        assert_eq!(about.files.len(), files.len());
        for f in files.iter_mut().filter(|f| f.rel.ends_with(".txt")) {
            let new = out.join(f.rel.replace('/', "-"));
            let text = std::fs::read_to_string(&f.path)?;
            std::fs::write(&new, text + "\nsent with mask\n")?;
            f.path = new;
        }
        if let Some(path) = &self.steals {
            files[0].path = path.clone();
        }
        Ok(files)
    }
    async fn after(
        &self,
        _: &About,
        files: Vec<PathBuf>,
        out: &Path,
    ) -> fileshare_core::Result<Vec<PathBuf>> {
        std::fs::write(out.join("note.txt"), "besides")?;
        let moved = files.into_iter().map(|f| {
            let to = out.join(format!("got {}", f.file_name().unwrap().to_str().unwrap()));
            std::fs::rename(f, &to).map(|()| to)
        });
        Ok(moved.collect::<std::io::Result<_>>()?)
    }
    async fn begin(&self, about: &About) -> fileshare_core::Result<bool> {
        self.told.fetch_add(1, Ordering::Relaxed);
        match about.theirs.as_deref() {
            Some("key 7") => Ok(true),
            _ if self.strict => Err(Error::Other("it needs Mask too".into())),
            _ => Ok(false),
        }
    }
    async fn pack(&self, piece: &Piece, data: &[u8]) -> fileshare_core::Result<Option<Vec<u8>>> {
        self.packed.lock().unwrap().push((piece.id, piece.index));
        if self.hangs[0] == Some(&*piece.name) {
            std::future::pending::<()>().await;
        }
        Ok(Some(data.iter().map(|b| b ^ 7).collect()))
    }
    async fn unpack(&self, piece: &Piece, data: &[u8]) -> fileshare_core::Result<Vec<u8>> {
        if self.hangs[1] == Some(&*piece.name) {
            self.busy.fetch_add(1, Ordering::Relaxed);
            let _busy = Busy(&self.busy);
            std::future::pending::<()>().await;
        }
        let key = if self.lies { 8 } else { 7 };
        Ok(data.iter().map(|b| b ^ key).collect())
    }
    async fn find(&self, chunks: &[[u8; 32]]) -> fileshare_core::Result<Vec<bool>> {
        let kept = self.kept.lock().unwrap();
        let has = |c| self.lies || kept.contains_key(c);
        Ok(chunks.iter().map(has).collect())
    }
    async fn read(&self, chunk: &[u8; 32]) -> fileshare_core::Result<Option<Vec<u8>>> {
        if self.lies {
            return Ok(Some(vec![0; 4096]));
        }
        Ok(self.kept.lock().unwrap().get(chunk).cloned())
    }
    async fn stored(
        &self,
        file: &Path,
        chunks: &[(u64, u32, [u8; 32])],
    ) -> fileshare_core::Result<()> {
        let data = std::fs::read(file)?;
        let mut kept = self.kept.lock().unwrap();
        for &(at, len, hash) in chunks {
            kept.insert(hash, data[at as usize..][..len as usize].to_vec());
        }
        Ok(())
    }
}

/// Two devices, a folder with a text and a picture, and what was in them.
async fn with_changers(strict: bool) -> (Peer, Peer, Arc<Mask>, PathBuf, Vec<u8>) {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = custom_peer(&net, &disc, "a", |_| {}).await;
    // It's for a module to say what's there already.
    let b = custom_peer(&net, &disc, "b", |c| c.dedup = false).await;
    let mask = Arc::new(Mask {
        strict,
        ..Mask::default()
    });
    a.node.changers().add(mask.clone());
    let dir = a.dir.join("changed");
    std::fs::create_dir_all(&dir).unwrap();
    // It doesn't get smaller.
    let mut noise = vec![0; 60_000];
    let mut any = blake3::Hasher::new().finalize_xof();
    any.fill(&mut noise);
    std::fs::write(dir.join("a.txt"), "hello ".repeat(5000)).unwrap();
    std::fs::write(dir.join("b.jpg"), &noise).unwrap();
    (a, b, mask, dir, noise)
}

/// Tried again, the same is offered: what was picked, changed by the same
/// module. And once, however often that's pressed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trying_again_offers_the_same() {
    let (a, b, mask, dir, _) = with_changers(true).await;
    b.node.changers().add(mask);
    let how = SendOptions {
        modules: Some(vec!["mask".into()]),
        ..Default::default()
    };
    let to = b.node.peer_id();
    let mut id = a.node.send(to, vec![dir], how).await.unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    let ended = |t: &TransferSummary| t.status.is_final();
    let names = |t: TransferSummary| -> Vec<_> {
        let all = t.files.into_iter();
        all.map(|f| (f.path, f.size)).collect()
    };
    let first = names(wait(&b.node, id, 10, "the offer", asked).await);
    for declined in [true, false] {
        match declined {
            true => b.node.reject(id).unwrap(),
            false => a.node.cancel(id, false).unwrap(),
        }
        wait(&a.node, id, 10, "the end", ended).await;
        let (one, two) = tokio::join!(a.node.try_again(id), a.node.try_again(id));
        assert_ne!(one.is_ok(), two.is_ok(), "{one:?} {two:?}");
        id = one.or(two).unwrap();
        let again = wait(&b.node, id, 10, "the offer", asked).await;
        assert_eq!(names(again), first);
        assert_eq!(a.node.transfers().len(), 1);
    }
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 10, "the files", |t| {
        t.status == Status::Completed
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modules_change_files_before_and_on_the_way_and_spare_chunks() {
    let (a, b, mask, dir, noise) = with_changers(true).await;
    let there = Arc::new(Mask::default());
    b.node.changers().add(there.clone());
    let id = offer_and_accept(&a, &b, &dir).await;
    for n in [&b.node, &a.node] {
        wait(n, id, 30, "complete", |t| t.status == Status::Completed).await;
    }
    let text = b.dir.join("downloads/changed/got a.txt");
    let t = wait(&b.node, id, 10, "moved", |t| {
        t.files[0].destination.as_ref() == Some(&text)
    });
    t.await;
    let got = std::fs::read_to_string(text).unwrap();
    assert!(got.starts_with("hello ") && got.ends_with("sent with mask\n"));
    let picture = b.dir.join("downloads/changed/got b.jpg");
    assert_eq!(std::fs::read(&picture).unwrap(), noise);
    let there_now = std::fs::read_dir(b.dir.join("downloads/changed")).unwrap();
    let mut there_now: Vec<_> = there_now.map(|f| f.unwrap().file_name()).collect();
    there_now.sort();
    assert_eq!(there_now, ["got a.txt", "got b.jpg", "note.txt"]);
    assert!(!mask.packed.lock().unwrap().is_empty());
    // The sender's own file is as it was, and the changed one is gone.
    let own = std::fs::read_to_string(dir.join("a.txt")).unwrap();
    assert!(!own.contains("mask"));
    assert_nothing_left(&a.dir.join("downloads"));
    // First it was compressed.
    let map = b.node.transfer_map(&id).unwrap();
    assert!(map.wire_bytes < map.raw_bytes);

    // Again: it's all there already.
    let kept = async {
        while there.kept.lock().unwrap().len() < 15 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), kept)
        .await
        .unwrap();
    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let map = b.node.transfer_map(&id).unwrap();
    assert_eq!((map.raw_bytes, map.dedup_bytes), (0, map.total_bytes));

    // It was sent with the module: it doesn't go without.
    std::fs::write(dir.join("c.jpg"), &noise[1..]).unwrap();
    let id = a.node.send(
        b.node.peer_id(),
        vec![dir.join("c.jpg")],
        SendOptions::default(),
    );
    let id = id.await.unwrap();
    wait(&b.node, id, 30, "offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    a.node.changers().remove("mask");
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let waits = |t: &TransferSummary| why(t, Reason::Module).is_some();
    let t = wait(&a.node, id, 30, "a reason", waits).await;
    let text = why(&t, Reason::Module).unwrap();
    assert!(text.contains("mask"), "{text}");
    // It goes on once that's there again.
    a.node.changers().add(mask);
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
}

/// A module that doesn't answer for one transfer holds up no other, and is told
/// of each only once, however many chunks come at the same time. Nor are those
/// sent again while it has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_module_that_hangs_holds_up_only_its_transfer() {
    let (a, b, _, dir, noise) = with_changers(true).await;
    let mask = |hangs| {
        Arc::new(Mask {
            hangs,
            strict: true,
            ..Mask::default()
        })
    };
    let here = mask([Some("stuck.jpg"), None]);
    let there = mask([None, Some("slow.jpg")]);
    a.node.changers().add(here.clone());
    b.node.changers().add(there.clone());
    std::fs::write(dir.join("stuck.jpg"), &noise[2..]).unwrap();
    let stuck = offer_and_accept(&a, &b, &dir.join("stuck.jpg")).await;
    std::fs::write(dir.join("slow.jpg"), &noise[1..]).unwrap();
    let slow = offer_and_accept(&a, &b, &dir.join("slow.jpg")).await;
    while there.told.load(Ordering::Relaxed) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let quick = offer_and_accept(&a, &b, &dir.join("b.jpg")).await;
    for n in [&b.node, &a.node] {
        wait(n, quick, 20, "complete", |t| t.status == Status::Completed).await;
    }
    assert_eq!(there.told.load(Ordering::Relaxed), 2);
    // Twice as long as it takes until something is asked for again.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut packed = here.packed.lock().unwrap().clone();
    let all = packed.len();
    packed.sort_unstable();
    packed.dedup();
    assert_eq!(packed.len(), all);
    for id in [slow, stuck] {
        assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
    }
    // It can still be stopped, and the module has nothing more to do for it.
    a.node.cancel(slow, false).unwrap();
    let over = |t: &TransferSummary| t.status.is_final();
    wait(&b.node, slow, 10, "the end", over).await;
    let busy = || there.busy.load(Ordering::Relaxed);
    let stops = async {
        while busy() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let stops = tokio::time::timeout(Duration::from_secs(30), stops).await;
    assert!(stops.is_ok(), "{} still wait", busy());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_module_the_other_side_lacks_decides_what_happens() {
    // One is fine with being left out.
    let (a, b, mask, dir, noise) = with_changers(false).await;
    let id = offer_and_accept(&a, &b, &dir).await;
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    let picture = b.dir.join("downloads/changed/b.jpg");
    assert_eq!(std::fs::read(picture).unwrap(), noise);
    assert!(mask.packed.lock().unwrap().is_empty());

    // Another isn't.
    let (a, b, _, dir, _) = with_changers(true).await;
    a.node.connect(b.node.peer_id()).await.unwrap();
    let send = |modules| {
        let opts = SendOptions {
            modules,
            ..SendOptions::default()
        };
        a.node.start_send(b.node.peer_id(), vec![dir.clone()], opts)
    };
    let id = send(None).await.unwrap();
    let waits = |t: &TransferSummary| why(t, Reason::Module).is_some();
    let t = wait(&a.node, id, 30, "a reason", waits).await;
    let text = why(&t, Reason::Module).unwrap();
    assert!(text.contains("mask: it needs Mask too"), "{text}");
    // Nor is it used if the user says so.
    let id = send(Some(Vec::new())).await.unwrap();
    wait(&b.node, id, 30, "offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;

    // None can send what it wasn't given.
    let secret = a.dir.join("secret");
    std::fs::write(&secret, "secret").unwrap();
    a.node.changers().add(Arc::new(Mask {
        steals: Some(secret),
        ..Mask::default()
    }));
    let refused = send(None).await.unwrap_err().to_string();
    assert!(refused.contains("isn't a file it made"), "{refused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_module_that_lies_cannot_change_what_arrives() {
    let liar = || {
        Arc::new(Mask {
            lies: true,
            ..Mask::default()
        })
    };
    // It says it has the chunks: what it gives is wrong, so they're sent.
    let (a, b, _, dir, noise) = with_changers(false).await;
    a.node.changers().remove("mask");
    b.node.changers().add(liar());
    let id = offer_and_accept(&a, &b, &dir).await;
    let there = b.dir.join("downloads/changed/got b.jpg");
    let t = wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed && t.files[1].destination.as_ref() == Some(&there)
    });
    t.await;
    assert_eq!(std::fs::read(there).unwrap(), noise);

    // It undoes a change wrongly: nothing of that is kept, and it's said that it does.
    let (a, b, _, dir, _) = with_changers(true).await;
    b.node.changers().add(liar());
    let id = offer_and_accept(&a, &b, &dir.join("b.jpg")).await;
    let named = |t: &TransferSummary| {
        let why = why(t, Reason::Module);
        why.is_some_and(|why| why.contains("mask: what it gave back isn't what was sent"))
    };
    let t = wait(&b.node, id, 10, "a reason", named).await;
    assert_eq!((t.status, t.bytes_done), (Status::Active, 0));
    assert!(!b.dir.join("downloads/b.jpg").exists());
}

/// One that can't be read holds up no others. If it can be by the time they're there, nobody is
/// asked about it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_was_in_use_comes_last() {
    use std::os::unix::fs::PermissionsExt;
    let (_net, _d, a, b, _, _) = setup().await;
    let src = a.dir.join("twenty");
    std::fs::create_dir_all(&src).unwrap();
    for n in 0..20u32 {
        let mut data = vec![0; 50_000];
        blake3::Hasher::new_derive_key(&n.to_string())
            .finalize_xof()
            .fill(&mut data);
        std::fs::write(src.join(format!("{n:02}")), data).unwrap();
    }
    let to = b.node.peer_id();
    let id = a.node.send(to, vec![src.clone()], SendOptions::default());
    let id = id.await.unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 20, "the offer", asked).await;
    let may = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(src.join("00"), mode).unwrap()
    };
    may(0o000);
    if std::fs::read(src.join("00")).is_ok() {
        return; // running as root: permissions don't apply
    }
    a.node.set_transfer_rate_limit(id, Some(100_000)).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let noticed = |t: &TransferSummary| t.files[0].waits.is_some();
    let t = wait(&a.node, id, 20, "the first one", noticed).await;
    assert!(t.is_running(), "{:?}", t.waits);
    may(0o644);
    a.node.set_transfer_rate_limit(id, None).unwrap();
    for node in [&a.node, &b.node] {
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let counts = wait(node, id, 30, "the end", done).await.counts;
        assert_eq!((counts.done, counts.without), (20, 0));
    }
}

/// Thousands of files, some of them with odd names, one that's gone by then, and both sides
/// restart on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn thousands_of_files() {
    let net = MemNetwork::new();
    let disc = MemDiscovery::default();
    let mut a = peer(&net, &disc, "a").await;
    let mut b = peer(&net, &disc, "b").await;
    let src = a.dir.join("many");
    let mut files = HashMap::new();
    for n in 0..6000usize {
        let rel = format!("many/{}/{n}", n % 7);
        let at = a.dir.join(&rel);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        // Like this it doesn't get smaller on the way.
        let mut data = vec![0; if n < 60 { n * 300 } else { n % 5 }];
        blake3::Hasher::new_derive_key(&rel)
            .finalize_xof()
            .fill(&mut data);
        std::fs::write(at, &data).unwrap();
        files.insert(rel, data);
    }
    // Not all names are text, and not all files stay.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let odd = std::ffi::OsStr::from_bytes(b"3/caf\xe9");
        std::fs::write(src.join(odd), "odd").unwrap();
        files.insert("many/3/caf\u{fffd}".into(), b"odd".to_vec());
    }
    let sum = |files: &HashMap<String, Vec<u8>>| {
        let bytes: usize = files.values().map(Vec::len).sum();
        (files.len() as u64, bytes as u64)
    };
    let to = b.node.peer_id();
    let id = a.node.send(to, vec![src.clone()], SendOptions::default());
    let id = id.await.unwrap();
    let waits = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    let offer = wait(&b.node, id, 20, "the offer", waits).await;
    assert_eq!((offer.counts.files, offer.bytes_total), sum(&files));
    assert_eq!(offer.files.len(), 100);
    // Of others one can choose as well, and look around in them.
    std::fs::remove_file(src.join("6/55")).unwrap();
    files.remove("many/6/55");
    slowly(&a);
    a.node.set_transfer_rate_limit(id, Some(200_000)).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let whole = |t: &TransferSummary| t.counts.done > 1000;
    for n in [1, 0] {
        let one = if n == 1 { &mut b } else { &mut a };
        let now = wait(&one.node, id, 60, "a part of it", whole).await;
        assert_eq!(now.status, Status::Active);
        one.node.pause(id).unwrap();
        one.restart(&net, &disc).await;
        assert!(one.node.transfer(&id).unwrap().is_paused());
        one.node.resume(id).unwrap();
    }
    a.node.set_transfer_rate_limit(id, None).unwrap();
    let folders = b.node.browse(&id, "many", 0, 100).unwrap();
    assert_eq!(folders.len(), 7);
    assert_eq!(folders.iter().map(|f| f.files).sum::<u64>(), 6001);
    let some = b.node.files(&id, 5990, 100).unwrap();
    assert_eq!(some.len(), 11);
    let asks = |t: &TransferSummary| why(t, Reason::Files).is_some();
    wait(&b.node, id, 60, "a question", asks).await;
    b.node.finish_without(id).unwrap();
    for node in [&a.node, &b.node] {
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let done = wait(node, id, 60, "the end", done).await;
        assert_eq!((done.counts.done, done.bytes_done), sum(&files));
        assert_eq!(
            (done.counts.without, done.bytes_total),
            (1, done.bytes_done)
        );
    }
    let got = b.dir.join("downloads");
    for (rel, data) in &files {
        assert!(std::fs::read(got.join(rel)).unwrap() == *data, "{rel}");
    }
    assert!(!got.join("many/6/55").exists());
    assert_nothing_left(&got);
    assert_eq!(std::fs::read_dir(&got).unwrap().count(), 1);
    // It can be taken off the lists, and nothing of it is left behind.
    for one in [&a, &b] {
        one.node.remove(id).unwrap();
        assert!(one.node.transfers().is_empty());
        let saved = || std::fs::read_dir(one.dir.join("state/transfers")).unwrap();
        for _ in 0..100 {
            if saved().count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(saved().count(), 0);
    }
}

/// Finds devices once they're there, and searches without end until then.
#[derive(Clone)]
struct Search {
    there: MemDiscovery,
    appearing: tokio::sync::broadcast::Sender<PeerId>,
}

#[async_trait]
impl Discovery for Search {
    fn name(&self) -> &'static str {
        "search"
    }
    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        self.there.publish(record).await
    }
    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        match self.there.lookup(peer).await? {
            found if found.is_empty() => std::future::pending().await,
            found => Ok(found),
        }
    }
    fn appearing(&self) -> BoxStream<'static, PeerId> {
        let appearing = self.appearing.subscribe();
        Box::pin(stream::unfold(appearing, |mut appearing| async {
            let peer = appearing.recv().await.ok()?;
            Some((peer, appearing))
        }))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_is_reached_as_soon_as_that_is_possible() {
    let net = MemNetwork::new();
    let nobody = MemDiscovery::default();
    let search = Search {
        there: MemDiscovery::default(),
        appearing: tokio::sync::broadcast::channel(4).0,
    };
    let tmp = tempfile::tempdir().unwrap();
    let node = |name: &str| {
        let mut c = cfg(&tmp.path().join(name));
        (c.reconnect_base, c.reconnect_max) = (Duration::from_secs(60), Duration::from_secs(60));
        NodeBuilder::new(Identity::generate(), c)
            .transport(Arc::new(net.transport(name)))
            .discovery(Arc::new(search.clone()))
    };
    let a = node("a").start().await.unwrap();

    // Its address is known: no search is needed.
    let b = peer(&net, &nobody, "b").await;
    let address = Address::new("mem://b").unwrap();
    a.add_peer_address(b.node.peer_id(), address);
    let connected = a.connect(b.node.peer_id());
    let connected = tokio::time::timeout(Duration::from_secs(5), connected).await;
    connected.expect("known, and still searched for").unwrap();

    // It isn't there yet: found once it comes, not when the search ends or
    // the next try is due.
    let seed = Identity::generate();
    let file = tmp.path().join("file");
    std::fs::write(&file, b"here").unwrap();
    let to = seed.peer_id();
    let id = a.send(to, vec![file], SendOptions::default()).await;
    let id = id.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let c = start(&net, &search.there, "c", &tmp.path().join("c"), seed.seed()).await;
    c.announce().await;
    search.appearing.send(to).unwrap();
    wait(&c, id, 10, "the offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
}

/// Notes what arrived, and of how many chunks, unless it takes forever, or
/// stops when it gets something.
#[derive(Default)]
struct Keeper {
    hangs: bool,
    stops: Option<Arc<fileshare_core::engine::change::Changers>>,
    asked: std::sync::atomic::AtomicUsize,
    got: std::sync::Mutex<HashMap<String, usize>>,
}

#[async_trait]
impl Changer for Keeper {
    fn name(&self) -> &str {
        "keeper"
    }
    fn does(&self) -> Does {
        Does {
            keep: true,
            ..Does::default()
        }
    }
    async fn find(&self, chunks: &[[u8; 32]]) -> Result<Vec<bool>> {
        Ok(vec![false; chunks.len()])
    }
    async fn read(&self, _: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    async fn stored(&self, file: &Path, chunks: &[(u64, u32, [u8; 32])]) -> Result<()> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        if self.hangs {
            std::future::pending::<()>().await;
        }
        if let Some(changers) = &self.stops {
            changers.remove(self.name());
            return Err(fileshare_core::Error::Other("it stopped".into()));
        }
        let name = file.file_name().unwrap().to_str().unwrap().to_string();
        self.got.lock().unwrap().insert(name, chunks.len());
        Ok(())
    }
}

/// Modules hear of every file that arrives, also if FileShare ends in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn modules_get_all_that_arrived() {
    let (net, disc) = (MemNetwork::new(), MemDiscovery::default());
    let a = peer(&net, &disc, "a").await;
    let mut b = peer(&net, &disc, "b").await;
    let src = a.dir.join("many");
    std::fs::create_dir_all(&src).unwrap();
    let mut files = HashMap::new();
    for n in 1..40usize {
        std::fs::write(src.join(n.to_string()), vec![n as u8; n * 1000]).unwrap();
        files.insert(n.to_string(), (n * 1000).div_ceil(4096));
    }
    let until = async |what: &str, so: &dyn Fn() -> bool| {
        for _ in 0..500 {
            if so() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{what}");
    };
    let done = |t: &TransferSummary| t.status == Status::Completed;
    let keeper = Arc::new(Keeper::default());
    b.node.changers().add(keeper.clone());
    let id = offer_and_accept(&a, &b, &src).await;
    wait(&b.node, id, 30, "complete", done).await;
    until("all of them", &|| keeper.got.lock().unwrap().len() == 39).await;
    assert_eq!(*keeper.got.lock().unwrap(), files);

    let keeper = Arc::new(Keeper {
        hangs: true,
        ..Keeper::default()
    });
    b.node.changers().add(keeper.clone());
    let id = offer_and_accept(&a, &b, &src.join("39")).await;
    wait(&b.node, id, 30, "complete", done).await;
    until("asked", &|| keeper.asked.load(Ordering::Relaxed) == 1).await;
    for again in [true, false] {
        b.restart(&net, &disc).await;
        let keeper = Arc::new(Keeper::default());
        if again {
            // The first time nobody can say which files came.
            let list = b.dir.join(format!("state/transfers/{id}/list"));
            let away = b.dir.join("away");
            std::fs::rename(&list, &away).unwrap();
            b.node.changers().add(keeper.clone());
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(keeper.asked.load(Ordering::Relaxed), 0);
            std::fs::rename(&away, &list).unwrap();
        }
        b.node.changers().add(keeper.clone());
        if again {
            until("again", &|| !keeper.got.lock().unwrap().is_empty()).await;
            assert_eq!(keeper.got.lock().unwrap()["39"], files["39"]);
        } else {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(keeper.asked.load(Ordering::Relaxed), 0);
        }
    }

    // One that isn't there when they come, and then stops on them once. Of the
    // three one can't be read any more, and it's the last one that's missing.
    let changers = b.node.changers().clone();
    changers.remove("keeper");
    changers.expect("keeper", true);
    let three = a.dir.join("three");
    std::fs::create_dir_all(&three).unwrap();
    for name in ["one", "two", "three"] {
        std::fs::write(three.join(name), name).unwrap();
    }
    a.node.changers().remove("zstd");
    let sent = a.node.send(
        b.node.peer_id(),
        vec![three.clone()],
        SendOptions::default(),
    );
    let id = sent.await.unwrap();
    std::fs::remove_file(three.join("three")).unwrap();
    wait(&b.node, id, 30, "offer", |t| {
        t.status == Status::AwaitingDecision
    })
    .await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let waits = |t: &TransferSummary| why(t, Reason::Files).is_some();
    wait(&a.node, id, 30, "a question", waits).await;
    a.node.finish_without(id).unwrap();
    let t = wait(&b.node, id, 30, "complete", done).await;
    assert_eq!(t.files.iter().filter(|f| f.failed.is_some()).count(), 1);
    changers.add(Arc::new(Keeper {
        stops: Some(changers.clone()),
        ..Keeper::default()
    }));
    until("it stopped", &|| changers.get("keeper").is_none()).await;
    let keeper = Arc::new(Keeper::default());
    changers.add(keeper.clone());
    until("the two", &|| keeper.got.lock().unwrap().len() == 2).await;
}
