//! Several devices that are sent the same files pass on to each other what they
//! have. Each can only send so much per second, as at home.

mod liars;
mod net;

use fileshare_core::{
    discovery::MemDiscovery,
    engine::{AcceptOptions, Event, NodeConfig, SendOptions, TransferSummary},
    manifest::{Share, TransferId},
    store::Status,
    Identity, PeerId,
};
use net::{noise, start, Device, Net, Plug};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};
use tokio::time::Instant;

type Files = Vec<(String, Vec<u8>)>;

/// The first one sends to all others.
struct Group {
    all: Vec<Device>,
    disc: MemDiscovery,
    tweak: fn(&mut NodeConfig),
    who: Vec<PeerId>,
    ids: Vec<TransferId>,
    files: Files,
    started: Instant,
    _dir: tempfile::TempDir,
}

const SIZE: usize = 2_000_000;

impl Group {
    /// Devices that send at these speeds. Those that don't `agree` only take the
    /// file from the sender.
    async fn new(speeds: &[u64], agree: impl Fn(usize) -> bool) -> Self {
        let file = ("file.bin".into(), noise(SIZE, 7));
        Self::with(speeds, agree, vec![file], |_| ()).await
    }

    async fn with(
        speeds: &[u64],
        agree: impl Fn(usize) -> bool,
        files: Files,
        tweak: fn(&mut NodeConfig),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (net, disc) = (Net::default(), MemDiscovery::default());
        let mut all = Vec::new();
        for (n, speed) in speeds.iter().enumerate() {
            let name = format!("d{n}");
            let (dir, plug) = (dir.path().join(&name), Plug::new(&net, &name, *speed));
            let seed = Identity::generate().seed();
            let node = start((&dir, &plug, seed), &disc, tweak, Arc::default()).await;
            let up = plug.mine();
            all.push(Device {
                node,
                plug,
                up,
                dir,
                seed,
            });
        }
        let agreed: Vec<_> = (0..all.len()).filter(|n| agree(*n)).collect();
        let who: Vec<PeerId> = agreed.iter().map(|n| all[*n].node.peer_id()).collect();
        for n in &agreed {
            let groups = vec![who.iter().copied().collect()];
            all[*n].node.policy().set_groups(groups);
        }
        let mut picked = Vec::new();
        for (name, data) in &files {
            let at = dir.path().join("src").join(name);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, data).unwrap();
            picked.push(dir.path().join("src").join(name.split('/').next().unwrap()));
        }
        picked.dedup();
        // They've met before.
        for d in &all[1..] {
            all[0].node.connect(d.node.peer_id()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let share = Share {
            id: TransferId::random(),
            with: who[1..].to_vec(),
        };
        let mut ids = Vec::new();
        for (n, d) in all.iter().enumerate().skip(1) {
            let how = SendOptions {
                share: agree(n).then(|| share.clone()),
                ..Default::default()
            };
            let mut events = d.node.subscribe();
            let sends = &all[0].node;
            let id = sends.send(d.node.peer_id(), picked.clone(), how).await;
            ids.push(id.unwrap());
            while !matches!(events.recv().await.unwrap(), Event::OfferReceived { .. }) {}
        }
        for d in &all {
            d.up.sent.store(0, Relaxed);
        }
        Self {
            all,
            disc,
            tweak,
            who,
            ids,
            files,
            started: Instant::now(),
            _dir: dir,
        }
    }

    fn accept(&self, n: usize) {
        let how = AcceptOptions::default();
        self.all[n].node.accept(self.ids[n - 1], how).unwrap();
    }

    fn of(&self, n: usize) -> TransferSummary {
        self.all[n].node.transfer(&self.ids[n - 1]).unwrap()
    }

    /// The sender's user presses "Try again".
    async fn again(&self, n: usize) -> TransferId {
        let id = self.all[0].node.try_again(self.ids[n - 1]).await.unwrap();
        while self.all[n].node.transfer(&id).is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        id
    }

    async fn restart(&mut self, n: usize) {
        let d = &mut self.all[n];
        d.node.shutdown();
        tokio::time::sleep(Duration::from_secs(1)).await;
        d.node = start(
            (&d.dir, &d.plug, d.seed),
            &self.disc,
            self.tweak,
            Arc::default(),
        )
        .await;
        let groups = vec![self.who.iter().copied().collect()];
        d.node.policy().set_groups(groups);
        d.node.groups_changed();
    }

    /// How long it took until these have all of it.
    async fn done(&self, who: impl IntoIterator<Item = usize>, within: u64) -> f64 {
        for n in who {
            let end = self.started + Duration::from_secs(within);
            while self.of(n).status != Status::Completed {
                let (t, sent) = (self.of(n), self.sent());
                let (status, done) = (t.status, t.bytes_done);
                assert!(Instant::now() < end, "{n}: {status:?} {done} {sent:.2?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            for (name, data) in &self.files {
                let got = std::fs::read(self.all[n].dir.join("got").join(name)).unwrap();
                assert!(got == *data, "{n}: something else came for {name}");
            }
        }
        self.started.elapsed().as_secs_f64()
    }

    /// How often each sent all of it.
    fn sent(&self) -> Vec<f64> {
        let size: usize = self.files.iter().map(|(_, data)| data.len()).sum();
        let sent = |d: &Device| d.up.sent.load(Relaxed) as f64 / size as f64;
        self.all.iter().map(sent).collect()
    }
}

/// Five who get it from a sixth, all as fast: it takes little longer than for a
/// single one, not five times as long.
#[tokio::test(start_paused = true)]
async fn the_sender_sends_it_about_once() {
    let g = Group::new(&[200_000; 6], |_| true).await;
    (1..6).for_each(|n| g.accept(n));
    let took = g.done(1..6, 60).await;
    let sent = g.sent();
    assert!(took < 15.0, "{took} s, {sent:.2?}");
    assert!(sent[0] < 1.4, "{sent:.2?}");
}

/// Without having agreed they get it all the same, but only from the sender, and
/// the others don't hear of them.
#[tokio::test(start_paused = true)]
async fn who_did_not_agree_gets_it_from_the_sender() {
    let g = Group::new(&[200_000; 4], |n| n != 3).await;
    (1..4).for_each(|n| g.accept(n));
    g.done(1..4, 90).await;
    let sent = g.sent();
    assert!((2.0..2.5).contains(&sent[0]), "{sent:.2?}");
    assert!(
        sent[1] > 0.4 && sent[2] > 0.4 && sent[3] < 0.05,
        "{sent:.2?}"
    );
    let (one, three) = (g.all[1].node.peer_id(), &g.all[3].node);
    assert!(!three.connected().contains(&one));
}

/// One who can hardly send anything holds nobody up.
#[tokio::test(start_paused = true)]
async fn nobody_waits_for_a_slow_one() {
    let g = Group::new(&[200_000, 200_000, 10_000, 200_000], |_| true).await;
    (1..4).for_each(|n| g.accept(n));
    let took = g.done([1, 3, 2], 90).await;
    let sent = g.sent();
    // Twice the file at the speed of the sender, with the help of two.
    assert!(took < 20.0, "{took} s, {sent:.2?}");
}

/// Nor one that's suddenly gone, with pieces that only it had.
#[tokio::test(start_paused = true)]
async fn nobody_waits_for_one_that_is_gone() {
    let g = Group::new(&[200_000; 4], |_| true).await;
    (1..4).for_each(|n| g.accept(n));
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(g.of(2).bytes_done > 0);
    g.all[2].up.here.send_replace(false);
    let took = g.done([1, 3], 60).await;
    assert!(took < 20.0, "{took} s");
    // It's back later, and gets the rest.
    g.all[2].up.here.send_replace(true);
    g.done([2], 200).await;
}

/// It keeps the connections, but nothing comes any more.
#[tokio::test(start_paused = true)]
async fn nobody_waits_for_one_that_is_silent() {
    let g = Group::new(&[200_000; 4], |_| true).await;
    (1..4).for_each(|n| g.accept(n));
    tokio::time::sleep(Duration::from_secs(4)).await;
    g.all[2].up.speed.store(1, Relaxed);
    let took = g.done([1, 3], 90).await;
    assert!(took < 40.0, "{took} s");
}

/// The sender leaves once all of it is somewhere: they go on by themselves.
#[tokio::test(start_paused = true)]
async fn they_go_on_without_the_sender() {
    let g = Group::new(&[200_000; 4], |_| true).await;
    g.accept(1);
    g.done([1], 60).await;
    g.accept(2);
    g.accept(3);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(g.of(2).status == Status::Active);
    g.all[0].up.here.send_replace(false);
    g.done([2, 3], 90).await;
    // It hears of that once it's back.
    assert!(g.all[0].node.transfer(&g.ids[1]).unwrap().status == Status::Active);
    g.all[0].up.here.send_replace(true);
    let end = Instant::now() + Duration::from_secs(120);
    while g.all[0].node.transfer(&g.ids[1]).unwrap().status != Status::Completed {
        assert!(Instant::now() < end);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Who takes no part any more isn't asked, and asks nobody.
#[tokio::test(start_paused = true)]
async fn leaving_the_group_counts_at_once() {
    let g = Group::new(&[200_000; 4], |_| true).await;
    (1..4).for_each(|n| g.accept(n));
    tokio::time::sleep(Duration::from_secs(4)).await;
    let node = &g.all[3].node;
    node.policy().set_groups(Vec::new());
    node.groups_changed();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let before = g.sent()[3];
    g.done(1..4, 90).await;
    assert!(g.sent()[3] - before < 0.02, "{before} {:?}", g.sent());
}

/// All of it is on the disks of others, and what each has of it is known again.
#[tokio::test(start_paused = true)]
async fn it_goes_on_after_a_restart() {
    let mut g = Group::new(&[200_000; 4], |_| true).await;
    (1..4).for_each(|n| g.accept(n));
    tokio::time::sleep(Duration::from_secs(4)).await;
    let before = g.of(2).bytes_done;
    assert!(before > 0);
    g.restart(2).await;
    g.restart(0).await;
    let took = g.done(1..4, 60).await;
    let sent = g.sent();
    assert!(took < 25.0 && sent[0] < 1.6, "{took} s, {sent:.2?}");
    assert!(sent[1..].iter().all(|n| *n > 0.3), "{sent:.2?}");
}

/// A folder with many small files, some large ones and some without content, that
/// takes several parts.
#[tokio::test(start_paused = true)]
async fn many_files_in_parts() {
    let size = |n: usize| match n % 50 {
        0 => 100_000,
        1 => 0,
        _ => 1000 + n * 7 % 3000,
    };
    let file = |n| (format!("all/{}/{n}.bin", n % 7), noise(size(n), n as u64));
    let files = (0..300).map(file).collect();
    let g = Group::with(&[200_000; 4], |_| true, files, |c| c.part_list = 12_000).await;
    assert!(g.of(1).parts.is_some());
    (1..4).for_each(|n| g.accept(n));
    let took = g.done(1..4, 120).await;
    let sent = g.sent();
    assert!(sent[0] < 2.0, "{took} s, {sent:.2?}");
}

/// What a file is made of can be had of the others too, and is checked.
#[tokio::test(start_paused = true)]
async fn lists_of_chunks_come_from_the_others_too() {
    let files = (0..4)
        .map(|n| (format!("{n}.bin"), noise(500_000, n)))
        .collect();
    let g = Group::with(&[200_000; 3], |_| true, files, |_| ()).await;
    g.accept(1);
    g.done([1], 60).await;
    // It hasn't even begun with it.
    g.all[0].up.here.send_replace(false);
    g.accept(2);
    g.done([2], 90).await;
}

/// What someone changed or deleted since it came isn't passed on.
#[tokio::test(start_paused = true)]
async fn what_changed_comes_from_the_sender() {
    let g = Group::new(&[200_000; 3], |_| true).await;
    g.accept(1);
    g.done([1], 60).await;
    let at = g.all[1].dir.join("got/file.bin");
    let mut data = g.files[0].1.clone();
    data[SIZE / 2..].fill(7);
    std::fs::write(at, data).unwrap();
    g.accept(2);
    g.done([2], 60).await;
    let sent = g.sent();
    assert!(sent[1] < 0.6, "{sent:.2?}");
}

/// One who pauses gives nothing either, and goes on where it was.
#[tokio::test(start_paused = true)]
async fn pausing_stops_both_ways() {
    let g = Group::new(&[200_000; 4], |_| true).await;
    (1..4).for_each(|n| g.accept(n));
    tokio::time::sleep(Duration::from_secs(4)).await;
    g.all[2].node.pause(g.ids[1]).unwrap();
    // What was on its way still arrives.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let (sent, there) = (g.sent()[2], g.of(2).bytes_done);
    let took = g.done([1, 3], 60).await;
    assert!(g.sent()[2] - sent < 0.02, "{sent} {:.2?}", g.sent());
    assert!(took < 20.0 && g.of(2).bytes_done == there, "{took} s");
    g.all[2].node.resume(g.ids[1]).unwrap();
    g.done([2], 60).await;
}

/// Who has everything doesn't give it to the others over a metered connection,
/// and does again later.
#[tokio::test(start_paused = true)]
async fn what_is_kept_waits_for_a_free_connection() {
    let g = Group::new(&[400_000; 3], |_| true).await;
    g.accept(1);
    g.done([1], 60).await;
    g.all[0].up.here.send_replace(false);
    g.all[1].node.set_pause_on_metered(true);
    g.all[1].node.set_metered(true);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let sent = g.sent()[1];
    g.accept(2);
    tokio::time::sleep(Duration::from_secs(30)).await;
    let more = g.sent()[1] - sent;
    assert!(more < 0.01, "{more:.3} of it over a metered connection");
    g.all[1].node.set_metered(false);
    g.done([2], 60).await;
}

/// Sent again after a no, it's shared like the first time.
#[tokio::test(start_paused = true)]
async fn sent_again_they_still_share() {
    let mut g = Group::new(&[200_000; 3], |_| true).await;
    g.all[2].node.reject(g.ids[1], "no").unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    g.ids[1] = g.again(2).await;
    g.restart(2).await;
    (1..3).for_each(|n| g.accept(n));
    g.done(1..3, 60).await;
    assert!(g.sent()[0] < 1.3, "{:.2?}", g.sent());
}

/// The limit the user set for what goes out counts for this too.
#[tokio::test(start_paused = true)]
async fn upload_limits_count() {
    let g = Group::new(&[200_000; 3], |_| true).await;
    let mut limits = g.all[1].node.rate_limits();
    limits.upload = Some(5_000);
    g.all[1].node.set_rate_limits(limits);
    (1..3).for_each(|n| g.accept(n));
    let took = g.done(1..3, 60).await;
    let most = (took + 2.0) * 5_000.0 / SIZE as f64 + 0.03;
    assert!(g.sent()[1] < most, "{took} s, {:.2?} {most:.2}", g.sent());
}
