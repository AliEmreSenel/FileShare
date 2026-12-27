//! Speed limits, metered networks, file priorities, and resuming after
//! crashes that hit at awkward moments.

use fileshare_core::{
    cdc::How,
    discovery::MemDiscovery,
    engine::{AcceptOptions, Event, Node, NodeBuilder, NodeConfig, SendOptions, TransferSummary},
    manifest::TransferId,
    store::{Bitmap, FilePriority, FsStore, PeerEntry, RateLimits, StateStore, Status},
    transport::MemNetwork,
    wire::PauseWhy,
    Identity,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

struct Peer {
    node: Node,
    dir: PathBuf,
    seed: [u8; 32],
    name: String,
    _tmp: tempfile::TempDir,
}

fn cfg(dir: &Path) -> NodeConfig {
    let mut c = NodeConfig::new(dir.join("state"), dir.join("downloads"));
    c.cut = How::Each(4096);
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
    c.picked = Some(dir.join("picked"));
    c
}

async fn start(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    dir: &Path,
    seed: [u8; 32],
) -> Node {
    start_as(net, disc, name, cfg(dir), seed).await
}

async fn start_as(
    net: &MemNetwork,
    disc: &MemDiscovery,
    name: &str,
    cfg: NodeConfig,
    seed: [u8; 32],
) -> Node {
    NodeBuilder::new(Identity::from_seed(seed), cfg)
        // Random test data doesn't compress; skip trying.
        .changers(Arc::default())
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

/// Incompressible bytes, different for each `seed`.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// `names` with sizes under `root/set`; returns the folder and contents.
fn write_files(root: &Path, files: &[(&str, usize)]) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let dir = root.join("set");
    std::fs::create_dir_all(&dir).unwrap();
    let mut out = Vec::new();
    for (i, (name, len)) in files.iter().enumerate() {
        let data = noise(*len, i as u64 + 1);
        std::fs::write(dir.join(name), &data).unwrap();
        out.push((format!("set/{name}"), data));
    }
    (dir, out)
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
                    "timeout waiting for {what}; state: {:?} {}/{} {:?}",
                    t.status, t.bytes_done, t.bytes_total, t.paused_reason
                );
            }
        } else if tokio::time::Instant::now() > deadline {
            panic!("timeout waiting for {what}: transfer unknown");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Offer `src` from `a` to `b` and wait until `b` has it to decide on.
async fn offer(a: &Peer, b: &Peer, src: &Path) -> TransferId {
    let mut ev = b.node.subscribe();
    let id = a
        .node
        .send(
            b.node.peer_id(),
            vec![src.to_path_buf()],
            SendOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                if transfer.id == id {
                    return;
                }
            }
        }
    })
    .await
    .expect("offer not received");
    id
}

fn received(b: &Peer, rel: &str) -> Option<Vec<u8>> {
    std::fs::read(b.dir.join("downloads").join(rel)).ok()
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
        let got = received(b, rel).unwrap_or_else(|| panic!("{rel} missing"));
        assert!(got == *data, "content mismatch in {rel}");
    }
}

/// Nothing named `name (1).ext` and the like: no file was fetched twice.
fn assert_no_duplicates(b: &Peer) {
    let dir = b.dir.join("downloads").join("set");
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        assert!(!n.contains(" ("), "duplicate download {n}");
    }
}

async fn setup(
    files: &[(&str, usize)],
) -> (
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
    let (src, data) = write_files(&a.dir.join("src"), files);
    (net, disc, a, b, src, data)
}

async fn timed_transfer(
    a: &Peer,
    b: &Peer,
    src: &Path,
    before_accept: impl FnOnce(TransferId),
) -> Duration {
    let id = offer(a, b, src).await;
    before_accept(id);
    let started = Instant::now();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 60, "receiver complete", |t| {
        t.status == Status::Completed
    })
    .await;
    started.elapsed()
}

// -- Speed limits -----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_upload_limit_paces_the_sender() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 450_000)]).await;
    let a_node = a.node.clone();
    // 150 kB/s with a one second burst: about 2 s for 450 kB.
    let took = timed_transfer(&a, &b, &src, move |id| {
        a_node.set_transfer_rate_limit(id, Some(150_000)).unwrap()
    })
    .await;
    check_received(&b, &files);
    assert!(
        took >= Duration::from_millis(1700),
        "limit not applied: {took:?}"
    );
    assert!(
        took <= Duration::from_secs(8),
        "far slower than the limit: {took:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_smallest_of_node_device_and_transfer_limits_wins() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 450_000)]).await;
    // Receiver: node 2 MB/s, this device 150 kB/s, this transfer 1 MB/s.
    b.node.set_rate_limits(RateLimits {
        upload: None,
        download: Some(2_000_000),
    });
    let _ = b.node.set_peer_rate_limits(
        a.node.peer_id(),
        RateLimits {
            upload: None,
            download: Some(150_000),
        },
    );
    let b_node = b.node.clone();
    let took = timed_transfer(&a, &b, &src, move |id| {
        b_node.set_transfer_rate_limit(id, Some(1_000_000)).unwrap()
    })
    .await;
    check_received(&b, &files);
    assert!(
        took >= Duration::from_millis(1700),
        "device limit not applied: {took:?}"
    );
    assert!(
        took <= Duration::from_secs(8),
        "far slower than the limit: {took:?}"
    );
    assert_eq!(
        b.node
            .peers()
            .iter()
            .find(|p| p.peer == Some(a.node.peer_id()))
            .unwrap()
            .limits
            .download,
        Some(150_000)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_upload_limit_applies_and_lifting_it_speeds_up() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 600_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(20_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let since = Instant::now();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let came = b.node.transfer(&id).unwrap().bytes_done as f64;
    // What may go at once, and one chunk more.
    let most = (since.elapsed().as_secs_f64() + 2.0) * 20_000.0;
    assert!(came < most, "upload limit ignored: {came} bytes");
    a.node.set_rate_limits(RateLimits::default());
    wait(&b.node, id, 20, "complete once unlimited", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

// -- Metered networks -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metered_network_holds_downloads_until_allowed_or_unmetered() {
    let (_n, _d, a, b, src, files) = setup(&[("one.bin", 200_000), ("two.bin", 200_000)]).await;
    b.node.set_pause_on_metered(true);
    b.node.set_metered(true);
    // So it isn't over before it's held again.
    a.node.set_rate_limits(RateLimits {
        upload: Some(20_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let held = wait(&b.node, id, 10, "held", |t| t.waiting_for_unmetered).await;
    assert!(!held.paused_local, "a hold is not a user pause");
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        b.node.transfer(&id).unwrap().bytes_done,
        0,
        "downloaded on a metered network"
    );
    // The sender is told why it stopped.
    wait(&a.node, id, 10, "sender sees why", |t| {
        t.paused_remote && t.remote_pause == Some(PauseWhy::Metered)
    })
    .await;

    // The user lets this one transfer use mobile data.
    b.node.set_allow_metered(id, true).unwrap();
    wait(&b.node, id, 10, "progress once allowed", |t| {
        t.bytes_done > 0 && !t.waiting_for_unmetered
    })
    .await;
    // Taking that back holds it again; Wi-Fi coming back releases it.
    b.node.set_allow_metered(id, false).unwrap();
    wait(&b.node, id, 10, "held again", |t| t.waiting_for_unmetered).await;
    a.node.set_rate_limits(RateLimits::default());
    b.node.set_metered(false);
    wait(&b.node, id, 30, "complete when unmetered", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn metered_sender_stops_sending_and_a_user_pause_survives_the_release() {
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 600_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(100_000),
        download: None,
    });
    a.node.set_pause_on_metered(true);
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 10, "some progress", |t| t.bytes_done > 0).await;
    a.node.set_metered(true);
    wait(&b.node, id, 10, "receiver sees the hold", |t| {
        t.remote_pause == Some(PauseWhy::Metered)
    })
    .await;
    let at = b.node.transfer(&id).unwrap().bytes_done;
    tokio::time::sleep(Duration::from_millis(800)).await;
    // Chunks already on the wire may land; nothing new is sent.
    assert!(
        b.node.transfer(&id).unwrap().bytes_done <= at + 16 * 4096,
        "sender kept sending while metered"
    );

    // The user pauses too: leaving the metered network must not resume it.
    a.node.pause(id).unwrap();
    a.node.set_rate_limits(RateLimits::default());
    a.node.set_metered(false);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t = a.node.transfer(&id).unwrap();
    assert!(t.paused_local && !t.waiting_for_unmetered);
    // ...and the other side now hears it's a user pause, not the network.
    wait(&b.node, id, 10, "receiver sees a user pause", |t| {
        t.paused_remote && t.remote_pause == Some(PauseWhy::User)
    })
    .await;
    a.node.resume(id).unwrap();
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

// -- Priorities -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn high_priority_files_finish_first_and_skipped_ones_are_not_fetched() {
    let (_n, _d, a, b, src, files) =
        setup(&[("a.bin", 150_000), ("b.bin", 150_000), ("c.bin", 150_000)]).await;
    // Slow enough that the order is visible.
    a.node.set_rate_limits(RateLimits {
        upload: Some(250_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    let t = b.node.transfer(&id).unwrap();
    let index = |name: &str| {
        t.files
            .iter()
            .find(|f| f.path.ends_with(name))
            .unwrap()
            .index
    };
    let (ia, ib, ic) = (index("a.bin"), index("b.bin"), index("c.bin"));
    // Decided before accepting, like ticking files in a torrent client.
    b.node
        .set_file_priority(id, &[ic], FilePriority::High)
        .unwrap();
    b.node
        .set_file_priority(id, &[ia], FilePriority::Skip)
        .unwrap();
    let mut ev = b.node.subscribe();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let mut order = Vec::new();
    let done = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match ev.recv().await {
                Ok(Event::FileCompleted { id: i, index, .. }) if i == id => order.push(index),
                Ok(Event::TransferUpdated { transfer })
                    if transfer.id == id && transfer.status == Status::Completed =>
                {
                    return transfer
                }
                _ => {}
            }
        }
    })
    .await
    .expect("transfer did not complete");
    assert_eq!(order, vec![ic, ib], "high priority file must finish first");
    assert!(
        received(&b, "set/a.bin").is_none(),
        "skipped file was downloaded"
    );
    check_received(&b, &files[1..]);
    let skipped = &done.files[ia as usize];
    assert_eq!(skipped.priority, FilePriority::Skip);
    assert!(skipped.failed.as_deref().unwrap().contains("Skipped"));
    // Progress counts only what was wanted.
    assert_eq!(done.bytes_total, 300_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn skipping_the_last_open_file_completes_the_transfer() {
    let (_n, _d, a, b, src, files) = setup(&[("a.bin", 20_000), ("b.bin", 400_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(60_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    let t = b.node.transfer(&id).unwrap();
    let ib = t
        .files
        .iter()
        .find(|f| f.path.ends_with("b.bin"))
        .unwrap()
        .index;
    let ia = t
        .files
        .iter()
        .find(|f| f.path.ends_with("a.bin"))
        .unwrap()
        .index;
    b.node
        .set_file_priority(id, &[ia], FilePriority::High)
        .unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 20, "a.bin done", |t| {
        t.files[ia as usize].complete
    })
    .await;
    b.node
        .set_file_priority(id, &[ib], FilePriority::Skip)
        .unwrap();
    wait(&b.node, id, 10, "completed", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 10, "sender completed", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files[..1]);
    // Only the sender decides nothing; the receiver can't be overruled.
    assert!(a
        .node
        .set_file_priority(id, &[ia], FilePriority::High)
        .is_err());
}

// -- Resuming after crashes -------------------------------------------------

/// A crash after the receiver recorded where a finished file goes but
/// before it moved the file there: the restart finishes the move instead of
/// downloading the file again under a new name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_between_recording_and_moving_a_file_finishes_the_move() {
    let (net, disc, a, mut b, src, files) = setup(&[("a.bin", 30_000), ("b.bin", 600_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(100_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    let t = b.node.transfer(&id).unwrap();
    let ia = t
        .files
        .iter()
        .find(|f| f.path.ends_with("a.bin"))
        .unwrap()
        .index;
    b.node
        .set_file_priority(id, &[ia], FilePriority::High)
        .unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let t = wait(&b.node, id, 20, "a.bin done", |t| {
        t.files[ia as usize].complete
    })
    .await;
    let dest = t.files[ia as usize].destination.clone().unwrap();
    assert!(t.status == Status::Active);
    b.node.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Put the state back to "recorded, not moved yet".
    let staged = b
        .dir
        .join("downloads")
        .join(format!(".fileshare-{id}"))
        .join(format!("{ia}.part"));
    std::fs::rename(&dest, &staged).unwrap();
    b.restart(&net, &disc).await;
    a.node.set_rate_limits(RateLimits::default());
    wait(&b.node, id, 30, "complete after restart", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
    assert_no_duplicates(&b);
}

/// Chunks the receiver had stored are checked again after a restart; one
/// damaged on disk while the app was closed is fetched again, and the
/// finished file is still exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damaged_staging_data_is_found_and_refetched_after_restart() {
    let (net, disc, a, mut b, src, files) = setup(&[("big.bin", 600_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(150_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 20, "some progress", |t| t.bytes_done > 120_000).await;
    b.node.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let staged = b
        .dir
        .join("downloads")
        .join(format!(".fileshare-{id}"))
        .join("0.part");
    let mut data = std::fs::read(&staged).unwrap();
    for byte in &mut data[100..200] {
        *byte ^= 0xFF;
    }
    std::fs::write(&staged, &data).unwrap();

    // It doesn't come again before that was seen.
    a.node.pause(id).unwrap();
    a.node.set_rate_limits(RateLimits::default());
    let state = FsStore::open(b.dir.join("state")).unwrap();
    let had = state.load_bitmap(&id, 0, 600_000u64.div_ceil(4096));
    let had = had.unwrap().unwrap().count() * 4096;
    b.restart(&net, &disc).await;
    wait(&b.node, id, 10, "the damaged piece is gone", |t| {
        t.bytes_done < had
    })
    .await;
    a.node.resume(id).unwrap();
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

/// A small file can be all there, but not in its place yet, when FileShare
/// ends. Then it gets there after the restart, if it's still what was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn small_files_that_were_all_there_are_finished_after_a_restart() {
    let (net, disc, a, mut b, src, files) = setup(&[("good", 1000), ("damaged", 1000)]).await;
    let id = offer(&a, &b, &src).await;
    a.node.pause(id).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    b.node.shutdown();
    let state = FsStore::open(b.dir.join("state")).unwrap();
    let staged = b.dir.join(format!("downloads/.fileshare-{id}"));
    std::fs::create_dir_all(&staged).unwrap();
    let mut there = Bitmap::new(1);
    there.set(0);
    for file in 0..2 {
        let t = a.node.transfer(&id).unwrap();
        let (_, data) = files
            .iter()
            .find(|f| f.0 == t.files[file as usize].path)
            .unwrap();
        let data = match t.files[file as usize].path.contains("good") {
            true => data.clone(),
            false => vec![1; data.len()],
        };
        std::fs::write(staged.join(format!("{file}.part")), data).unwrap();
        state.save_bitmap(&id, file, &there).unwrap();
    }
    b.restart(&net, &disc).await;
    // Only the damaged one has to come again.
    let good = |t: &TransferSummary| t.bytes_done == 1000;
    wait(&b.node, id, 30, "the good one is there", good).await;
    a.node.resume(id).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, id, 30, "complete", done).await;
    check_received(&b, &files);
}

/// Restart, kill and restart again many times at random points: the result
/// is always exact and nothing is downloaded twice under another name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_receiver_crashes_at_random_points() {
    let (net, disc, mut a, mut b, src, files) = setup(&[
        ("a.bin", 5_000),
        ("b.bin", 120_000),
        ("c.bin", 1),
        ("d.bin", 0),
        ("e.bin", 250_000),
    ])
    .await;
    let slowly = |a: &Peer| {
        a.node.set_rate_limits(RateLimits {
            upload: Some(20_000),
            download: None,
        });
    };
    slowly(&a);
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    for round in 0..8u64 {
        tokio::time::sleep(Duration::from_millis(60 + (round * 37) % 150)).await;
        let t = b.node.transfer(&id).unwrap();
        assert_eq!(t.status, Status::Active, "over before the end");
        b.restart(&net, &disc).await;
        if round % 3 == 2 {
            a.restart(&net, &disc).await;
            slowly(&a);
        }
    }
    a.node.set_rate_limits(RateLimits::default());
    wait(&b.node, id, 60, "complete after crashes", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
    assert_no_duplicates(&b);
    assert_nothing_left(&b.dir.join("downloads"));
}

// -- Clear reasons ----------------------------------------------------------

/// A folder that can't be written pauses the transfer (nothing is lost)
/// and says why and what to do; once fixed, resuming finishes it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unwritable_folder_pauses_with_a_clear_reason() {
    // Nothing can be written, or only not where it all goes in the end.
    for folder in ["downloads", "downloads/set"] {
        unwritable(folder).await;
    }
}

#[cfg(unix)]
async fn unwritable(folder: &str) {
    use std::os::unix::fs::PermissionsExt;
    let (_n, _d, a, b, src, files) = setup(&[("big.bin", 100_000)]).await;
    let downloads = b.dir.join(folder);
    std::fs::create_dir_all(&downloads).unwrap();
    std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(downloads.join("probe"), b"x").is_ok() {
        // Running as root: permissions aren't enforced, nothing to test.
        std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let mut events = b.node.subscribe();
    let t = wait(&b.node, id, 5, "paused with a reason", |t| {
        t.paused_reason.is_some()
    })
    .await;
    let reason = t.paused_reason.unwrap();
    assert!(
        reason.contains("isn't allowed to write")
            && reason.contains("big.bin")
            && reason.contains("resume"),
        "{reason}"
    );
    assert!(t.paused_local && t.status == Status::Active);
    // The sender learns it's a problem on the receiving side, not a pause.
    wait(&a.node, id, 10, "sender told why", |t| {
        t.remote_pause == Some(PauseWhy::CantSave)
    })
    .await;
    // Nor does it try again, whatever else was on its way.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut said = 0;
    while let Ok(event) = events.try_recv() {
        said += usize::from(matches!(event, Event::Warning { .. }));
    }
    assert_eq!(said, 1);
    assert!(b.node.transfer(&id).unwrap().paused_local);
    std::fs::set_permissions(&downloads, std::fs::Permissions::from_mode(0o755)).unwrap();
    b.node.resume(id).unwrap();
    let t = wait(&b.node, id, 20, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    assert!(t.paused_reason.is_none());
    check_received(&b, &files);
}

/// One file that can't be read, or not be saved, holds up none of the others.
/// Whose it is gets asked, and then both users learn which it is.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_bad_file_holds_up_no_others() {
    use std::os::unix::fs::PermissionsExt;
    let failed = |p: &Peer, id: &TransferId| -> Vec<_> {
        let files = p.node.transfer(id).unwrap().files;
        files.into_iter().filter_map(|f| f.failed).collect()
    };
    for (saved, helped) in [(false, false), (false, true), (true, false), (true, true)] {
        let (_n, _d, a, b, src, mut files) = setup(&[("a", 9000), ("z", 300_000)]).await;
        let (from, to) = (src.join("sub/b"), b.dir.join("downloads/set/sub"));
        std::fs::create_dir(src.join("sub")).unwrap();
        std::fs::write(&from, noise(70_000, 7)).unwrap();
        let id = offer(&a, &b, &src).await;
        if saved {
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(&to, "in the way").unwrap();
        } else {
            std::fs::set_permissions(&from, std::fs::Permissions::from_mode(0o0)).unwrap();
            if std::fs::read(&from).is_ok() {
                return; // As root.
            }
        }
        b.node.accept(id, AcceptOptions::default()).unwrap();
        let asks = |t: &TransferSummary| t.paused_reason.is_some();
        let whose = if saved { &b } else { &a };
        let t = wait(&whose.node, id, 20, "a question", asks).await;
        let why = t.paused_reason.unwrap();
        let is = match saved {
            true => why.contains("\"set/sub/b\" can't be saved here"),
            false => why.contains("b can't be read") && why.contains(src.to_str().unwrap()),
        };
        assert!(is, "{why}");
        check_received(&b, &files);
        assert_eq!(b.node.transfer(&id).unwrap().status, Status::Active);
        if helped {
            match saved {
                true => std::fs::remove_file(&to).unwrap(),
                false => {
                    let open = std::fs::Permissions::from_mode(0o644);
                    std::fs::set_permissions(&from, open).unwrap()
                }
            }
            files.push(("set/sub/b".into(), noise(70_000, 7)));
        }
        // If it can be read again, that's seen.
        if saved || !helped {
            whose.node.resume(id).unwrap();
        }
        let done = |t: &TransferSummary| t.status == Status::Completed;
        for p in [&a, &b] {
            wait(&p.node, id, 20, "the end", done).await;
            let why = failed(p, &id);
            assert_eq!(why.len(), usize::from(!helped), "{why:?}");
            let is = |why: &String| match saved {
                true => why.contains("a file where its folder belongs"),
                false => why.contains("On the sending device, b can't be read"),
            };
            assert!(why.iter().all(is), "{why:?}");
        }
        check_received(&b, &files);
        assert_nothing_left(&b.dir.join("downloads"));
    }
}

/// Where a folder leads to another disk, files get there too.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_can_be_on_another_disk() {
    use std::os::unix::fs::MetadataExt;
    let (_n, _d, a, b, src, files) = setup(&[("a", 100_000), ("b", 0)]).await;
    let other = tempfile::tempdir_in("/dev/shm").unwrap();
    let downloads = b.dir.join("downloads");
    std::fs::create_dir_all(&downloads).unwrap();
    let disk = |p: &Path| std::fs::metadata(p).unwrap().dev();
    assert_ne!(disk(&downloads), disk(other.path()), "one disk only");
    std::os::unix::fs::symlink(other.path(), downloads.join("set")).unwrap();
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, id, 10, "complete", done).await;
    check_received(&b, &files);
    assert_eq!(std::fs::read_dir(other.path()).unwrap().count(), 2);
}

/// What can't be saved about a device is said, counts all the same, and is
/// saved once that works again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_with_a_full_disk() {
    let (_n, _d, a, b, ..) = setup(&[]).await;
    let at = b.dir.join("state/peers.json");
    let _ = std::fs::remove_file(&at);
    std::fs::create_dir(&at).unwrap();
    let them = a.node.peer_id();
    assert!(b.node.block_peer(them, true).is_err());
    let blocked = |all: &[PeerEntry]| all.iter().any(|p| p.peer == Some(them) && p.blocked);
    assert!(blocked(&b.node.peers()));
    std::fs::remove_dir(&at).unwrap();
    let since = std::time::Instant::now();
    loop {
        let saved = std::fs::read(&at).unwrap_or_default();
        if serde_json::from_slice(&saved).is_ok_and(|all: Vec<PeerEntry>| blocked(&all)) {
            break;
        }
        assert!(since.elapsed().as_secs() < 10, "it's never saved");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    b.node.block_peer(them, false).unwrap();
    assert!(b.node.remove_peer(&them).unwrap());
}

/// Whoever the user takes something from is a contact from then on, and everyone
/// who shows contacts hears it. One that's removed is new when they come back,
/// and says what they're called. And nobody's a contact for having been blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_the_user_deals_with_is_a_contact() {
    let (_n, _d, a, b, src, _) = setup(&[("a", 1000)]).await;
    let them = a.node.peer_id();
    a.node.set_display_name(Some("Zoe".into()));
    let known = || {
        let mut all = b.node.peers().into_iter();
        all.find(|p| p.peer == Some(them)).map(|p| !p.is_stranger())
    };
    for _ in 0..2 {
        let id = offer(&a, &b, &src).await;
        let named = |t: &TransferSummary| t.peer_name.as_deref() == Some("Zoe");
        wait(&b.node, id, 10, "a name", named).await;
        assert_eq!(known(), Some(false));
        for blocked in [true, false] {
            b.node.block_peer(them, blocked).unwrap();
        }
        assert_eq!(known(), Some(false));
        let id = offer(&a, &b, &src).await;
        // What came before has been told by then.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut told = b.node.subscribe();
        b.node.accept(id, AcceptOptions::default()).unwrap();
        let heard = async {
            // Another one may be on its way still.
            while !matches!(told.recv().await, Ok(Event::PeerUpdated { peer }) if peer == them)
                || known() != Some(true)
            {}
        };
        let heard = tokio::time::timeout(Duration::from_secs(5), heard).await;
        assert!(heard.is_ok(), "nobody hears of the contact");
        assert_eq!(known(), Some(true));
        let done = |t: &TransferSummary| t.status == Status::Completed;
        wait(&b.node, id, 10, "done", done).await;
        assert!(b.node.remove_peer(&them).unwrap());
    }
}

/// Whoever does something too late, or twice, hears why it can't be, and nothing
/// comes of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_comes_too_late_does_nothing() {
    let (_n, _d, a, b, src, files) = setup(&[("a", 100_000)]).await;
    let (me, them) = (a.node.peer_id(), b.node.peer_id());
    let no = |did: fileshare_core::Result<()>, why: &str| {
        let said = did.expect_err(why).to_string();
        assert!(said.contains(why), "{said}");
    };
    let id = offer(&a, &b, &src).await;
    let nothing = AcceptOptions {
        files: Some(vec![7]),
        ..Default::default()
    };
    no(b.node.accept(id, nothing), "at least one file");
    // It's not theirs to answer.
    no(
        a.node.accept(id, AcceptOptions::default()),
        "already answered",
    );
    no(a.node.retry(id), "Only transfers that failed");
    for node in [&a.node, &b.node] {
        no(node.remove(id), "cancel it first");
    }
    a.node.pause(id).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    no(
        b.node.accept(id, AcceptOptions::default()),
        "already answered",
    );
    no(b.node.reject(id, "no"), "already answered");
    no(b.node.remove(id), "cancel it first");
    a.node.resume(id).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    for node in [&b.node, &a.node] {
        wait(node, id, 10, "done", done).await;
        no(node.pause(id), "already finished");
        no(node.retry(id), "Only transfers that failed");
        let _ = node.cancel(id, "too late");
        assert_eq!(node.transfer(&id).unwrap().status, Status::Completed);
    }
    check_received(&b, &files);

    let id = offer(&a, &b, &src).await;
    b.node.reject(id, "no").unwrap();
    let declined = |t: &TransferSummary| matches!(t.status, Status::Rejected { .. });
    wait(&a.node, id, 10, "declined", declined).await;
    // Pressed twice, it's sent once.
    let (one, two) = tokio::join!(a.node.try_again(id), a.node.try_again(id));
    let new = one.or(two.map_err(|_| ())).expect("neither is sent");
    let all = a.node.transfers();
    let offered: Vec<_> = all.iter().filter(|t| t.status == Status::Offered).collect();
    assert_eq!(offered.iter().map(|t| t.id).collect::<Vec<_>>(), [new]);

    a.node.block_peer(them, true).unwrap();
    let sent = a.node.send(them, vec![src.clone()], SendOptions::default());
    no(sent.await.map(|_| ()), "unblock it");
    no(a.node.connect(them).await, "blocked");
    b.node.remove_peer(&me).unwrap();
}

/// Nothing goes on with a device that's blocked, in either direction. It only
/// hears of that once it may connect again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocking_ends_what_was_going() {
    let (net, _d, a, b, src, _) = setup(&[("a", 100_000)]).await;
    let (me, them) = (b.node.peer_id(), a.node.peer_id());
    let came = offer(&a, &b, &src).await;
    let sent = b.node.send(them, vec![src], SendOptions::default());
    let sent = sent.await.unwrap();
    let offered = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&a.node, sent, 10, "offered", offered).await;
    b.node.block_peer(them, true).unwrap();
    let over = |by: bool| move |t: &TransferSummary| matches!(t.status, Status::Cancelled { by_local, .. } if by_local == by);
    for id in [came, sent] {
        assert!(over(true)(&b.node.transfer(&id).unwrap()));
        assert!(!a.node.transfer(&id).unwrap().status.is_terminal());
    }
    assert!(b.node.accept(came, AcceptOptions::default()).is_err());

    // It tries to go on with that for days: now and then, not all the time. It
    // never seems connected.
    let (mut heard, before) = (a.node.subscribe(), net.links());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let tries = net.links() - before;
    assert!((1..30).contains(&tries), "tried {tries} times");
    while let Ok(e) = heard.try_recv() {
        assert!(!matches!(e, Event::SessionUp { .. }));
    }
    b.node.block_peer(them, false).unwrap();
    a.node.connect(me).await.unwrap();
    for id in [came, sent] {
        wait(&a.node, id, 10, "told", over(false)).await;
    }
}

// -- Several at once --------------------------------------------------------

async fn accepted(a: &Peer, b: &Peer, name: &str, size: usize) -> TransferId {
    let file = a.dir.join(name);
    std::fs::write(&file, noise(size, size as u64)).unwrap();
    let id = offer(a, b, &file).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    id
}

/// They share what there is: small ones don't wait for a large one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_transfer_holds_up_no_small_ones() {
    let (_n, _d, a, b, ..) = setup(&[]).await;
    b.node.set_rate_limits(RateLimits {
        upload: None,
        download: Some(1_000_000),
    });
    let large = accepted(&a, &b, "large", 20_000_000).await;
    wait(&b.node, large, 10, "a start", |t| t.bytes_done > 1_000_000).await;
    // Several, as it could be chance for one.
    for n in 0..6 {
        let small = accepted(&a, &b, &format!("small{n}"), 20_000 + n).await;
        let done = |t: &TransferSummary| t.status == Status::Completed;
        wait(&b.node, small, 10, "a small one", done).await;
    }
    let large = b.node.transfer(&large).unwrap();
    assert_eq!(large.status, Status::Active);
}

/// A limit for one transfer slows down that one only, until it's lifted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_limit_for_one_transfer_is_for_that_one() {
    let (net, disc, a, mut b, ..) = setup(&[]).await;
    b.node.shutdown();
    let patient = NodeConfig {
        request_timeout: Duration::from_secs(60),
        ..cfg(&b.dir)
    };
    b.node = start_as(&net, &disc, &b.name, patient, b.seed).await;
    b.node.announce().await;
    let done = |t: &TransferSummary| t.status == Status::Completed;
    let file = a.dir.join("limited");
    std::fs::write(&file, noise(1_000_000, 1)).unwrap();
    let slow = offer(&a, &b, &file).await;
    // A minute for each chunk. So nothing comes for a while, and it looks as if
    // the way to that device were as slow.
    a.node.set_transfer_rate_limit(slow, Some(70)).unwrap();
    b.node.accept(slow, AcceptOptions::default()).unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let fast = accepted(&a, &b, "fast", 1_000_001).await;
    wait(&b.node, fast, 30, "the one without a limit", done).await;
    assert!(b.node.transfer(&slow).unwrap().bytes_done <= 4096);
    a.node.set_transfer_rate_limit(slow, None).unwrap();
    wait(&b.node, slow, 30, "the other one", done).await;
}

/// One side fails; the other reconnects before the user retries. The
/// failure must hold the transfer on the other side, not cancel it there,
/// or the retry has nothing left to talk to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_works_after_the_other_side_reconnected() {
    let (net, disc, a, mut b, src, files) = setup(&[("big.bin", 200_000)]).await;
    a.node.set_rate_limits(RateLimits {
        upload: Some(100_000),
        download: None,
    });
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 10, "some progress", |t| t.bytes_done > 0).await;
    // The receiver fails (as on a bad hash list) while it is offline.
    b.node.shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let rec = b
        .dir
        .join("state/transfers")
        .join(id.to_string())
        .join("record.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&rec).unwrap()).unwrap();
    v["status"] = serde_json::to_value(Status::Failed {
        reason: "test failure".into(),
    })
    .unwrap();
    std::fs::write(&rec, serde_json::to_vec(&v).unwrap()).unwrap();
    b.restart(&net, &disc).await;
    assert!(matches!(
        b.node.transfer(&id).unwrap().status,
        Status::Failed { .. }
    ));
    // The sender reconnects and asks to resume: it is told to wait.
    let t = wait(&a.node, id, 10, "sender holds", |t| {
        t.remote_pause == Some(PauseWhy::Failed)
    })
    .await;
    assert_eq!(t.status, Status::Active);
    a.node.set_rate_limits(RateLimits::default());
    b.node.retry(id).unwrap();
    wait(&b.node, id, 30, "complete after retry", |t| {
        t.status == Status::Completed
    })
    .await;
    wait(&a.node, id, 30, "sender complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

// -- Preparing (hashing before the offer) -----------------------------------

/// What someone declined by mistake, or was cancelled, is sent once more: the
/// folder that was picked, not each file in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trying_again_after_a_no_sends_it_once_more() {
    let (_net, _disc, a, b, src, files) = setup(&[("one", 3000), ("two", 3000)]).await;
    std::fs::create_dir(src.join("in")).unwrap();
    std::fs::rename(src.join("two"), src.join("in/two")).unwrap();
    let id = offer(&a, &b, &src).await;
    b.node.reject(id, "no").unwrap();
    let ended = |t: &TransferSummary| t.status.is_final();
    wait(&a.node, id, 10, "the no", ended).await;
    let new = a.node.try_again(id).await.unwrap();
    assert!(a.node.transfer(&id).is_none());
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, new, 10, "the offer", asked).await;
    let heard = |t: &TransferSummary| t.status == Status::Offered && !t.unheard;
    wait(&a.node, new, 10, "hearing of that", heard).await;
    b.node.accept(new, AcceptOptions::default()).unwrap();
    wait(&b.node, new, 10, "the files", ended).await;
    assert_eq!(received(&b, "set/one"), Some(files[0].1.clone()));
    assert_eq!(received(&b, "set/in/two"), Some(files[1].1.clone()));
}

fn pending_sends(p: &Peer) -> usize {
    std::fs::read_dir(p.dir.join("state").join("sending"))
        .map(|d| d.count())
        .unwrap_or(0)
}

/// A send shows up at once as preparing, reports how far hashing has got,
/// and can be cancelled before anything is offered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preparing_shows_progress_and_can_be_cancelled() {
    let (_n, _d, a, b, _src, _) = setup(&[("small.bin", 10)]).await;
    // Large but sparse: costs no disk space, still has to be read and hashed.
    let big = a.dir.join("big.img");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(2 << 30)
        .unwrap();
    let id = a
        .node
        .start_send(b.node.peer_id(), vec![big], SendOptions::default())
        .await
        .unwrap();
    let t = a.node.transfer(&id).expect("listed straight away");
    let h = t.preparing.expect("shown as preparing");
    assert_eq!((h.bytes_total, h.files_total), (2 << 30, 1));
    assert_eq!(t.files.len(), 1);
    assert_eq!(pending_sends(&a), 1, "remembered for a restart");
    let t = wait(&a.node, id, 30, "hashing under way", |t| {
        t.preparing.as_ref().is_some_and(|h| h.bytes_done > 0)
    })
    .await;
    let h = t.preparing.unwrap();
    assert!(h.bytes_done < 2 << 30);
    assert_eq!(h.current.as_deref(), Some("big.img"));

    a.node.cancel(id, "user").unwrap();
    let t = a.node.transfer(&id).unwrap();
    assert!(
        matches!(t.status, Status::Cancelled { by_local: true, .. }) && t.preparing.is_none(),
        "{:?}",
        t.status
    );
    assert_eq!(pending_sends(&a), 0);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(b.node.transfer(&id).is_none(), "offered although cancelled");
    a.node.remove(id).unwrap();
    assert!(a.node.transfer(&id).is_none());
}

/// A send of `src` whose sender ended while it was still being prepared.
async fn ends_while_preparing(
    (net, disc): (&MemNetwork, &MemDiscovery),
    a: &mut Peer,
    b: &Peer,
    src: &Path,
) -> TransferId {
    loop {
        let sent = a
            .node
            .start_send(b.node.peer_id(), vec![src.into()], Default::default());
        let id = sent.await.unwrap();
        a.node.shutdown();
        // Nothing offered yet, the send kept for later.
        if pending_sends(a) == 1 {
            return id;
        }
        // It was quicker.
        a.restart(net, disc).await;
        a.node.cancel(id, "again").unwrap();
    }
}

/// Quitting while files are hashed doesn't lose the send: it starts over
/// after the restart and goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_still_being_prepared_starts_over_after_a_restart() {
    let (net, disc, mut a, b, src, files) =
        setup(&[("one.bin", 3_000_000), ("two.bin", 2_000_000)]).await;
    let id = ends_while_preparing((&net, &disc), &mut a, &b, &src).await;
    assert!(!a
        .dir
        .join("state")
        .join("transfers")
        .join(id.to_string())
        .join("manifest.bin")
        .exists());
    a.restart(&net, &disc).await;
    assert!(
        a.node.transfer(&id).is_some(),
        "listed as soon as the app is back"
    );
    let mut ev = b.node.subscribe();
    let t = wait(&a.node, id, 30, "sent after restart", |t| {
        t.preparing.is_none() && t.status == Status::Offered
    })
    .await;
    assert_eq!(t.files.len(), 2);
    assert_eq!(pending_sends(&a), 0);
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(Event::OfferReceived { transfer }) = ev.recv().await {
                if transfer.id == id {
                    return;
                }
            }
        }
    })
    .await
    .expect("offer not received");
    b.node.accept(id, AcceptOptions::default()).unwrap();
    wait(&b.node, id, 30, "complete", |t| {
        t.status == Status::Completed
    })
    .await;
    check_received(&b, &files);
}

fn waits(t: &TransferSummary) -> bool {
    t.status == Status::Offered && t.paused_local && t.paused_reason.is_some()
}

/// A send that starts over waits for what isn't there any more, says what that
/// is, and goes on once it's back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn files_that_are_gone_after_a_restart_are_waited_for() {
    let (net, disc, mut a, b, src, files) = setup(&[("one.bin", 3_000_000)]).await;
    let id = ends_while_preparing((&net, &disc), &mut a, &b, &src).await;
    let away = src.with_file_name("away");
    std::fs::rename(&src, &away).unwrap();
    // The user may not have looked by then.
    for _ in 0..2 {
        a.restart(&net, &disc).await;
        let t = wait(&a.node, id, 30, "a reason", waits).await;
        let name = src.file_name().unwrap().to_str().unwrap();
        assert_eq!(t.files[0].path, name);
        assert!(t.preparing.is_some());
        let why = t.paused_reason.unwrap();
        assert!(why.contains(name) && !why.contains("os error"), "{why}");
        assert!(why.contains("by itself") && !why.contains("esume"), "{why}");
    }
    // Nothing would be left without it.
    a.node.resume(id).unwrap();
    wait(&a.node, id, 30, "the same", waits).await;
    // Nobody picked what's called the same now.
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("one.bin"), "another").unwrap();
    let other = |t: &TransferSummary| {
        let why = t.paused_reason.as_deref();
        why.is_some_and(|why| why.contains("isn't what it was"))
    };
    wait(&a.node, id, 30, "another reason", other).await;
    std::fs::remove_dir_all(&src).unwrap();
    std::fs::rename(&away, &src).unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 30, "offered", asked).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, id, 30, "complete", done).await;
    check_received(&b, &files);
}

/// If one of the files can't be read while they're prepared, that waits: until it
/// can be, or its user wants to send the others.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preparing_waits_for_a_file_that_cant_be_read() {
    use std::os::unix::fs::PermissionsExt;
    for goes_on in [false, true] {
        let sizes = [("locked.bin", 1000), ("ok.bin", 3_000_000)];
        let (net, disc, mut a, b, src, mut files) = setup(&sizes).await;
        let locked = src.join("locked.bin");
        let set = |mode| std::fs::set_permissions(&locked, PermissionsExt::from_mode(mode));
        set(0).unwrap();
        if std::fs::File::open(&locked).is_ok() {
            return; // running as root: permissions don't apply
        }
        let sent = a
            .node
            .start_send(b.node.peer_id(), vec![src.clone()], SendOptions::default());
        let id = sent.await.unwrap();
        let t = wait(&a.node, id, 10, "a reason", waits).await;
        let why = t.paused_reason.unwrap();
        let says = ["locked.bin", "can't be read", "Nothing was sent", "Resume"];
        assert!(says.iter().all(|part| why.contains(part)), "{why}");
        assert_eq!(pending_sends(&a), 1, "also after a restart");
        if goes_on {
            a.node.resume(id).unwrap();
            files.remove(0);
            // It was said once, whatever happens then.
            a.restart(&net, &disc).await;
        } else {
            set(0o644).unwrap();
        }
        let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
        wait(&b.node, id, 30, "offered", asked).await;
        b.node.accept(id, AcceptOptions::default()).unwrap();
        let done = |t: &TransferSummary| t.status == Status::Completed;
        for p in [&a, &b] {
            let t = wait(&p.node, id, 20, "complete", done).await;
            let failed = t.files.iter().filter(|f| f.failed.is_some());
            assert_eq!(failed.count(), usize::from(goes_on));
        }
        check_received(&b, &files);
    }
}

/// What an app only had to send it doesn't come back: nobody waits for that, or
/// gets another one that's called the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_picked_may_be_gone_for_good() {
    let (net, disc, mut a, b, ..) = setup(&[]).await;
    let picked = a.dir.join("picked/1");
    let file = picked.join("image.jpg");
    let pick = |what: &str| {
        std::fs::create_dir_all(&picked).unwrap();
        std::fs::write(&file, what).unwrap();
        (vec![file.clone()], SendOptions::default())
    };
    let gone = |t: &TransferSummary| {
        let why = "image.jpg isn't there any more. Pick it again";
        matches!(&t.status, Status::Failed { reason } if reason.contains(why))
    };
    let (files, opts) = pick("for b");
    let first = a.node.start_send(b.node.peer_id(), files, opts).await;
    let first = first.unwrap();
    a.node.shutdown();
    std::fs::remove_dir_all(&picked).unwrap();
    if b.node.transfer(&first).is_none() {
        a.restart(&net, &disc).await;
        wait(&a.node, first, 10, "it's gone", gone).await;
    }
    let (files, opts) = pick("another");
    let id = a.node.send(b.node.peer_id(), files, opts).await.unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 10, "offered", asked).await;
    std::fs::remove_dir_all(&picked).unwrap();
    b.node.accept(id, AcceptOptions::default()).unwrap();
    for p in [&a, &b] {
        wait(&p.node, id, 10, "it's gone", gone).await;
    }
}

/// Its user can stop one that's being prepared, or limit it, also over a restart.
/// Nothing's sent if all of it can't be read.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preparing_can_be_paused() {
    use std::os::unix::fs::PermissionsExt;
    let (net, disc, mut a, b, src, files) = setup(&[("one.bin", 1000)]).await;
    let set = |mode| {
        let file = src.join("one.bin");
        std::fs::set_permissions(file, PermissionsExt::from_mode(mode)).unwrap();
    };
    set(0);
    if std::fs::File::open(src.join("one.bin")).is_ok() {
        return; // running as root: permissions don't apply
    }
    let sent = a
        .node
        .start_send(b.node.peer_id(), vec![src.clone()], SendOptions::default());
    let id = sent.await.unwrap();
    wait(&a.node, id, 10, "a reason", waits).await;
    a.node.resume(id).unwrap();
    wait(&a.node, id, 10, "the same", waits).await;
    a.node.pause(id).unwrap();
    a.node.set_transfer_rate_limit(id, Some(7_000)).unwrap();
    set(0o644);
    let rests = |t: TransferSummary| {
        assert_eq!(t.rate_limit, Some(7_000));
        assert!(t.preparing.is_some() && t.paused_local && t.paused_reason.is_none());
        assert!(t.files[0]
            .path
            .starts_with(&*src.file_name().unwrap().to_string_lossy()));
    };
    rests(a.node.transfer(&id).unwrap());
    a.restart(&net, &disc).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    rests(a.node.transfer(&id).unwrap());
    a.node.resume(id).unwrap();
    let asked = |t: &TransferSummary| t.status == Status::AwaitingDecision;
    wait(&b.node, id, 30, "offered", asked).await;
    assert_eq!(a.node.transfer(&id).unwrap().rate_limit, Some(7_000));
    b.node.accept(id, AcceptOptions::default()).unwrap();
    let done = |t: &TransferSummary| t.status == Status::Completed;
    wait(&b.node, id, 20, "complete", done).await;
    check_received(&b, &files);
}

// -- Activity monitor --------------------------------------------------------

/// Network and disk use are counted (all nodes in a process share one
/// meter, so only growth is checked).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn activity_counts_network_and_disk() {
    use fileshare_core::engine::activity::meter;
    let before = meter().snapshot(1).totals;
    let (_n, _d, a, b, src, files) = setup(&[("x.bin", 400_000)]).await;
    timed_transfer(&a, &b, &src, |_| {}).await;
    check_received(&b, &files);
    let after = meter().snapshot(300).totals;
    assert!(
        after.net_in >= before.net_in + 400_000,
        "{before:?} -> {after:?}"
    );
    assert!(after.net_out >= before.net_out + 400_000);
    assert!(after.disk_write >= before.disk_write + 400_000);
    // Hashing before sending, then serving each chunk.
    assert!(after.disk_read >= before.disk_read + 800_000);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let snap = meter().snapshot(10);
    assert_eq!(snap.per_second.len(), 10);
    assert!(
        snap.per_second.iter().map(|s| s.net_in).sum::<u64>() > 0,
        "recent seconds show the transfer"
    );
}

/// Events and lists of a transfer with many files have the first of them and say
/// how many there are; asked for, it has them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_dont_have_all_of_many_files() {
    let names: Vec<_> = (0..250).map(|n| format!("{n:03}")).collect();
    let files: Vec<_> = names.iter().map(|n| (&**n, 10)).collect();
    let (_n, _d, a, b, src, _) = setup(&files).await;
    let mut heard = [a.node.subscribe(), b.node.subscribe()];
    let id = offer(&a, &b, &src).await;
    b.node.accept(id, AcceptOptions::default()).unwrap();
    for node in [&a.node, &b.node] {
        let done = |t: &TransferSummary| t.status == Status::Completed;
        let t = wait(node, id, 30, "completed", done).await;
        assert_eq!((t.files.len(), t.short), (250, None));
        let listed = node.transfers().remove(0);
        let short = listed.short.expect("only the first");
        assert_eq!((listed.files.len(), listed.file_count()), (100, 250));
        assert_eq!((short.done, listed.missing_count()), (250, 0));
        assert_eq!(listed.bytes_total, 2500);
    }
    for heard in &mut heard {
        while let Ok(mut ev) = heard.try_recv() {
            if let Some(t) = ev.summary() {
                assert_eq!(
                    (t.files.len(), t.file_count()),
                    (100, 250),
                    "{:?}",
                    t.status
                );
            }
        }
    }
}
