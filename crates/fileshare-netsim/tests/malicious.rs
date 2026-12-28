//! Malicious-actor chaos tests:
//! - Packet-level MITM (drop, replay, flip, inject, reorder).
//! - Stream-level MITM on Noise XX handshake & AEAD records.
//! - Old-session byte-transcript replay attack.
//! - Someone who sends files they shouldn't, other bytes than they said, and nonsense.

mod common;

use common::{
    assert_received_tree_exact, assert_terminal_completed, fast_node_config, make_quic_pair,
    replay_seed, send_and_accept, spawn_custom_peer, wait_status, write_compact_tree,
    write_standard_tree, SimPeer, DEFAULT_CHUNK_SIZE,
};
use fileshare_core::{
    crypto::SecureChannel,
    discovery::MemDiscovery,
    engine::{
        list::{Entry, List},
        rules::{End, Said, Says, Waits, Wanted},
        AcceptOptions, Event, SendOptions, Status, TransferSummary,
    },
    manifest::{chunk_hash, Share, TransferId},
    transport::Transport,
    wire::{Msg, Not, Region, Sharing, Why},
    Identity,
};
use fileshare_netsim::{
    rude_session, v4, LinkProfile, MitmController, MitmStreamPolicy, MitmTransport,
    PacketMitmConfig, SimNet, SimQuicConfig, SimQuicTransport, SimRng,
};
use std::{net::SocketAddr, ops::Range, sync::Mutex, time::Duration};

#[tokio::test(start_paused = true)]
async fn packet_level_mitm_drop_replay_flip_inject_reorder() {
    let seed = replay_seed(6001);
    let net = SimNet::new(seed);
    net.set_default_profile(LinkProfile::lan());

    let (ip_a, ip_b) = common::ipv4_pair();
    let (a, b, _) = make_quic_pair(&net, ip_a, ip_b, SimQuicConfig::default(), |_| {}).await;

    // Install active packet-level MITM in both directions.
    net.set_packet_mitm(
        a.host,
        b.host,
        Some(PacketMitmConfig {
            drop_prob: 0.15,
            replay_prob: 0.15,
            flip_prob: 0.10,
            inject_prob: 0.10,
            reorder_prob: 0.20,
            reorder_delay: Duration::from_millis(30),
            max_captured: 32,
        }),
    );
    net.set_packet_mitm(
        b.host,
        a.host,
        Some(PacketMitmConfig {
            drop_prob: 0.10,
            replay_prob: 0.10,
            flip_prob: 0.08,
            inject_prob: 0.08,
            reorder_prob: 0.15,
            reorder_delay: Duration::from_millis(25),
            max_captured: 32,
        }),
    );

    let rng = net.fork_rng();
    let (src_path, expected) = write_standard_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(60)).await;

    wait_status(
        &b.node,
        id,
        Duration::from_secs(600),
        "complete under packet MITM",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(60),
        "sender complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();

    let st = net.stats();
    assert!(st.packets_dropped_mitm > 0);
    assert!(st.packets_replayed > 0);
    assert!(st.packets_injected > 0);
}

#[tokio::test(start_paused = true)]
async fn stream_level_mitm_tampering_never_corrupts_destination_and_recovers() {
    let seed = replay_seed(6002);
    let net = SimNet::new(seed);
    let ip_a = v4(10, 7, 0, 1);
    let ip_b = v4(10, 7, 0, 2);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);

    let qa = SimQuicTransport::bind(
        net.clone(),
        ha,
        SocketAddr::new(ip_a, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qb = SimQuicTransport::bind(
        net.clone(),
        hb,
        SocketAddr::new(ip_b, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    // Wrap Alice's transport in an active stream-level MITM that flips, injects,
    // replays, reorders, and drops bytes inside Noise XX records!
    let mitm_ctl = MitmController::new(
        MitmStreamPolicy {
            active: true,
            drop_prob: 0.10,
            replay_prob: 0.15,
            reorder_prob: 0.15,
            flip_prob: 0.25,
            inject_prob: 0.15,
            after_bytes: 0,
            max_recorded_chunks: 16,
        },
        seed,
    );
    let ma = MitmTransport::wrap(qa.clone(), mitm_ctl.clone());

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let a = spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        fast_node_config(tmp_a.path()),
        sa,
        vec![(ma, qa.advertised_addresses())],
    )
    .await;
    let b = spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        fast_node_config(tmp_b.path()),
        sb,
        vec![(qb.clone(), qb.advertised_addresses())],
    )
    .await;

    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = a
        .node
        .send(b.node.peer_id(), vec![src_path], Default::default())
        .await
        .unwrap();

    // Let the MITM attack several connection attempts; nothing unverified may appear in Bob's dest.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_received_tree_exact(&b.download_dir(), &[]);
    let stats = mitm_ctl.stats();
    assert!(
        stats.flipped + stats.injected + stats.replayed + stats.dropped > 0,
        "MITM must have fired attacks"
    );

    // Now MITM loses active interception (or peer switches off compromised link):
    // transfer recovers cleanly and completes byte-exact.
    mitm_ctl.set_active(false);
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "offer arrives post-mitm",
        |t| t.status == Status::AwaitingDecision,
    )
    .await;
    b.node.accept(id, AcceptOptions::default()).unwrap();

    wait_status(
        &b.node,
        id,
        Duration::from_secs(120),
        "complete post-mitm",
        |t| t.status == Status::Completed,
    )
    .await;
    wait_status(
        &a.node,
        id,
        Duration::from_secs(30),
        "sender complete",
        |t| t.status == Status::Completed,
    )
    .await;

    assert_terminal_completed(&a.node, &b.node, id);
    assert_received_tree_exact(&b.download_dir(), &expected);
    a.assert_outside_untouched();
    b.assert_outside_untouched();
}

#[tokio::test(start_paused = true)]
async fn session_replay_attack_is_rejected() {
    let seed = replay_seed(6003);
    let net = SimNet::new(seed);
    let ip_a = v4(10, 8, 0, 1);
    let ip_b = v4(10, 8, 0, 2);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);

    let qa = SimQuicTransport::bind(
        net.clone(),
        ha,
        SocketAddr::new(ip_a, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qb = SimQuicTransport::bind(
        net.clone(),
        hb,
        SocketAddr::new(ip_b, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    let mitm_ctl = MitmController::new(
        MitmStreamPolicy {
            active: false,
            ..Default::default()
        },
        seed,
    );
    let ma = MitmTransport::wrap(qa.clone(), mitm_ctl.clone());

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();
    let a = spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        fast_node_config(tmp_a.path()),
        sa,
        vec![(ma.clone(), qa.advertised_addresses())],
    )
    .await;
    let b = spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        fast_node_config(tmp_b.path()),
        sb,
        vec![(qb.clone(), qb.advertised_addresses())],
    )
    .await;

    // Session 1: legitimate transfer, recorded by MitmTransport.
    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "session 1 complete",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b.download_dir(), &expected);

    // Tear down Alice's active session cleanly so a new dial happens.
    a.node.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(mitm_ctl.recorded_transcript_count() >= 1);

    // Session 2: MITM dials Bob and replays the recorded bytes of Session 1!
    let mut b_ev = b.node.subscribe();
    mitm_ctl.set_replay_next_session(true);
    let replay_res = ma.dial(&qb.advertised_addresses()[0]).await;
    assert!(replay_res.is_ok());
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(mitm_ctl.stats().replayed > 0, "nothing was sent again");

    // Bob must NOT accept any new transfer or emit OfferReceived from the replay.
    assert_eq!(
        b.node.transfers().len(),
        1,
        "replayed session must not create a transfer"
    );
    while let Ok(ev) = b_ev.try_recv() {
        assert!(
            !matches!(ev, Event::OfferReceived { .. }),
            "replayed session triggered OfferReceived"
        );
    }
    assert_received_tree_exact(&b.download_dir(), &expected);
    b.assert_outside_untouched();
}

/// Alice and Bob, and someone who says what they like to Bob.
async fn with_someone_rude(
    seed: u64,
) -> (SimPeer, SimPeer, Identity, impl AsyncFn() -> SecureChannel) {
    let net = SimNet::new(seed);
    let quic = SimQuicConfig::default();
    let (ip_a, ip_b, ip_r) = (v4(10, 9, 0, 1), v4(10, 9, 0, 2), v4(10, 9, 0, 3));
    let (alice, bob, _) = make_quic_pair(&net, ip_a, ip_b, quic.clone(), |_| {}).await;
    let host = net.add_host("rude", ip_r);
    let via = SimQuicTransport::bind(net, host, SocketAddr::new(ip_r, 4433), quic).unwrap();
    let who = Identity::from_seed([0x42; 32]);
    let (me, at, to) = (who.clone(), bob.quic_addr().unwrap(), bob.node.peer_id());
    let open = async move || rude_session(&me, &*via, &at, to).await.unwrap();
    (alice, bob, who, open)
}

fn gives(files: u64, bytes: u64) -> Said {
    Said {
        n: 1,
        says: Says::Gives,
        waits: Waits::NONE,
        wanted: Wanted {
            files,
            bytes,
            without: 0,
        },
    }
}

/// A page of a list with one file.
fn page_of(path: &str, size: u64) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let mut list = List::new(dir.path().join("list")).unwrap();
    let entry = Entry {
        path: path.into(),
        size,
        mtime: None,
        mode: None,
    };
    list.push(entry).unwrap();
    list.save().unwrap();
    list.raw(0).unwrap().unwrap()
}

fn offer(id: TransferId, size: u64, page: Vec<u8>, share: Option<Share>) -> Vec<u8> {
    let offer = Msg::Offer {
        id,
        said: gives(1, size),
        note: None,
        share,
        pages: 1,
        page,
    };
    offer.encode().unwrap()
}

/// What they say next, unless that's nothing for a while.
async fn hear(ch: &mut SecureChannel) -> Option<Msg> {
    let next = tokio::time::timeout(Duration::from_secs(5), ch.rx.recv()).await;
    Msg::decode(&next.ok()?.ok()?).ok()
}

#[tokio::test(start_paused = true)]
async fn nobody_writes_outside_the_folder() {
    let (_, bob, _, open) = with_someone_rude(replay_seed(6004)).await;
    let id = TransferId::random();
    let mut page = page_of("aa/escaped.bin", 5);
    let at = page.windows(3).position(|w| w == b"aa/").unwrap();
    page[at..at + 3].copy_from_slice(b"../");
    let mut ch = open().await;
    ch.tx.send(&offer(id, 5, page, None)).await.unwrap();
    while hear(&mut ch).await.is_some() {}
    assert!(bob.node.transfer(&id).is_none());
    bob.assert_outside_untouched();
}

/// Other bytes than what they said the file is made of, or what can't be.
#[tokio::test(start_paused = true)]
async fn what_is_not_what_was_said_never_counts() {
    let (_, bob, _, open) = with_someone_rude(replay_seed(6005)).await;
    let real = b"verified-authentic-payload-bytes-for-test".repeat(160);
    let size = real.len() as u64;
    let hash = chunk_hash(&real);
    let len = real.len() as u32;
    let lies: [&[(u32, [u8; 32])]; 5] = [
        &[(len, hash)],
        &[(len, [0xAA; 32])],
        &[(len - 1, hash)],
        &[(len, hash), (len, hash)],
        &[],
    ];
    for cuts in lies {
        let id = TransferId::random();
        let mut ch = open().await;
        let page = page_of("payload.bin", size);
        ch.tx.send(&offer(id, size, page, None)).await.unwrap();
        let asks = |t: &TransferSummary| t.status == Status::AwaitingDecision;
        wait_status(&bob.node, id, Duration::from_secs(10), "an offer", asks).await;
        bob.node.accept(id, AcceptOptions::default()).unwrap();
        let mut asked = 0;
        while let Some(msg) = hear(&mut ch).await {
            let answer = match msg {
                Msg::GetCuts { id, of } => Msg::Cuts {
                    id,
                    of,
                    cuts: cuts.to_vec(),
                    not: Vec::new(),
                },
                Msg::Get { id, what } => Msg::Pieces {
                    id,
                    data: vec![0xDE; what.iter().map(|(_, len)| *len as usize).sum()],
                    what,
                    by: Vec::new(),
                },
                _ => continue,
            };
            asked += 1;
            if asked > 20 || ch.tx.send(&answer.encode().unwrap()).await.is_err() {
                break;
            }
        }
        assert!(asked > 0);
        let t = bob.node.transfer(&id).unwrap();
        assert_ne!(t.status, Status::Completed);
        assert_eq!((t.bytes_done, t.counts.done), (0, 0));
        assert!(!bob.download_dir().join("payload.bin").exists());
        bob.node.cancel(id, false).unwrap();
        bob.node.remove(id).unwrap();
    }
    bob.assert_outside_untouched();
}

/// Numbers that are often a problem, or just any.
fn number(rng: &SimRng) -> u64 {
    let some = [0, 1, 2, 5, 904, 6560, 6561, 1 << 20, 16 << 20, 1 << 32];
    let more = [1 << 62, i64::MAX as u64, u64::MAX - 1, u64::MAX];
    match rng.gen_range_usize(0, 4) {
        0 => rng.next_u64(),
        1 => more[rng.choose_index(more.len())],
        _ => some[rng.choose_index(some.len())],
    }
}

fn range(rng: &SimRng) -> Range<u64> {
    let from = number(rng);
    match rng.gen_range_usize(0, 4) {
        0 => from..number(rng),
        _ => from..from.saturating_add(number(rng)),
    }
}

fn any(rng: &SimRng, ids: &[TransferId], share: &Share) -> Msg {
    fn some<T>(rng: &SimRng, one: impl Fn() -> T) -> Vec<T> {
        let n = rng.gen_range_usize(0, 4);
        (0..n).map(|_| one()).collect()
    }
    let id = ids[rng.choose_index(ids.len())];
    let bytes = || rng.random_bytes(rng.gen_range_usize(0, 2000));
    let region = || Region {
        files: range(rng),
        bytes: range(rng),
    };
    let at = || (number(rng), number(rng) as u32);
    let not = || {
        let all = [Why::Away, Why::Gone, Why::Unreadable, Why::Changed];
        let more = [Why::Left, Why::Unsaved];
        let all = [&all[..], &more].concat();
        Not {
            files: range(rng),
            why: all[rng.choose_index(all.len())],
            said: number(rng),
        }
    };
    let said = || {
        let all = [Says::Gives, Says::Thinks, Says::Takes, Says::Has];
        let all = [&all[..], &[Says::No, Says::Stops]].concat();
        let waits = postcard::to_stdvec(&(number(rng) as u16)).unwrap();
        Said {
            n: number(rng),
            says: all[rng.choose_index(all.len())],
            waits: postcard::from_bytes(&waits).unwrap(),
            wanted: Wanted {
                files: number(rng),
                bytes: number(rng),
                without: number(rng),
            },
        }
    };
    let page = || match rng.chance(0.5) {
        true => page_of("payload.bin", number(rng) >> 3),
        false => bytes(),
    };
    match rng.gen_range_usize(0, 17) {
        0 => Msg::Offer {
            id,
            said: said(),
            note: None,
            share: rng.chance(0.3).then(|| share.clone()),
            pages: number(rng),
            page: page(),
        },
        1 | 2 => Msg::Say {
            id,
            said: said(),
            heard: number(rng),
        },
        3 => Msg::Over {
            id,
            how: [None, Some(End::Complete), Some(End::Declined)][rng.choose_index(3)],
        },
        4 => Msg::GetList {
            id,
            page: number(rng),
        },
        5 => Msg::List {
            id,
            page: number(rng),
            data: page(),
        },
        6 | 7 => Msg::GetCuts { id, of: region() },
        8 => Msg::Cuts {
            id,
            of: region(),
            cuts: some(rng, || (number(rng) as u32, [7; 32])),
            not: some(rng, not),
        },
        9 | 10 => Msg::Get {
            id,
            what: some(rng, at),
        },
        11 => Msg::Pieces {
            id,
            what: some(rng, at),
            by: some(rng, || "zstd".to_string()),
            data: bytes(),
        },
        12 => Msg::Without {
            id,
            what: some(rng, at),
            not: some(rng, not),
        },
        13 | 14 => Msg::Got {
            id,
            files: number(rng),
            bytes: number(rng),
            new: some(rng, || range(rng)),
        },
        15 => Msg::Shares {
            id,
            what: match rng.gen_range_usize(0, 5) {
                0 => Sharing::Turn {
                    nth: number(rng) as u32,
                    of: number(rng) as u32,
                    near: Vec::new(),
                },
                1 => Sharing::Here { new: true },
                2 => Sharing::Has {
                    ranges: some(rng, || range(rng)),
                },
                3 => Sharing::Asked {
                    ranges: some(rng, || range(rng)),
                },
                _ => Sharing::Gone,
            },
        },
        _ => Msg::Signal { data: bytes() },
    }
}

/// They send Bob whatever, about what he sends them and what they send him. He goes on, and so
/// does what Alice sends him.
#[tokio::test(start_paused = true)]
async fn nonsense_harms_nobody_else() {
    static WRONG: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let at = info.location().map(ToString::to_string).unwrap_or_default();
        if at.contains("fileshare-core") {
            WRONG.lock().unwrap().push(info.to_string());
        }
        before(info);
    }));
    let seed = replay_seed(6006);
    let (alice, bob, who, open) = with_someone_rude(seed).await;
    let rng = SimRng::new(seed);
    let (set, expected) = write_standard_tree(&alice.src_dir(), 16 << 10, &rng);
    let patience = Duration::from_secs(60);
    let honest = send_and_accept(&alice, &bob, &set, patience).await;

    let all = [alice.node.peer_id(), bob.node.peer_id(), who.peer_id()];
    let share = Share {
        id: TransferId([9; 16]),
        with: all.to_vec(),
    };
    for d in [&alice, &bob] {
        d.node.policy().set_groups(vec![all.into()]);
    }

    let mine = bob.src_dir().join("payload.bin");
    std::fs::write(&mine, vec![7; 6560]).unwrap();
    let page = page_of("payload.bin", 6560);
    let mut said = 0;
    // Much of it ends what it's about, so there's always something new.
    for _ in 0..8 {
        // Half of it is about what all three get.
        let how = SendOptions {
            share: rng.chance(0.5).then(|| share.clone()),
            ..Default::default()
        };
        let (to, what) = (who.peer_id(), vec![mine.clone()]);
        let sent = bob.node.start_send(to, what, how.clone()).await;
        let ids = [sent.unwrap(), TransferId::random(), share.id];
        for round in 0..8 {
            let mut ch = open().await;
            let offer = offer(ids[1], 6560, page.clone(), how.share.clone());
            if ch.tx.send(&offer).await.is_err() {
                continue;
            }
            while let Some(msg) = hear(&mut ch).await {
                if matches!(msg, Msg::Say { id, .. } | Msg::Over { id, .. } if id == ids[1]) {
                    break;
                }
            }
            if round == 1 {
                let _ = bob.node.accept(ids[1], AcceptOptions::default());
            }
            for _ in 0..40 {
                // Mostly what isn't refused at once, as that ends the session.
                let right = std::iter::repeat_with(|| any(&rng, &ids, &share).encode().ok());
                let raw = match rng.chance(0.95) {
                    true => right.flatten().next().unwrap(),
                    false => postcard::to_stdvec(&any(&rng, &ids, &share)).unwrap(),
                };
                let sent = ch.tx.send(&raw).await.is_ok();
                let next = tokio::time::timeout(Duration::from_millis(20), ch.rx.recv());
                // It ended the session: the next one goes on.
                if !sent || next.await.is_ok_and(|r| r.is_err()) {
                    break;
                }
                said += 1;
            }
        }
    }
    assert!(said > 300, "only {said}");
    let done = |t: &TransferSummary| t.status.is_final();
    wait_status(&bob.node, honest, patience, "the honest one", done).await;
    assert_terminal_completed(&alice.node, &bob.node, honest);
    assert_received_tree_exact(&bob.download_dir(), &expected);
    bob.assert_outside_untouched();
    let wrong = WRONG.lock().unwrap();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test(start_paused = true)]
async fn pake_pairing_over_quic_defeats_mitm_and_wrong_codes() {
    let seed = replay_seed(6005);
    let net = SimNet::new(seed);
    let ip_a = v4(10, 11, 0, 1);
    let ip_b = v4(10, 11, 0, 2);
    let ip_e = v4(10, 11, 0, 3);
    let ha = net.add_host("alice", ip_a);
    let hb = net.add_host("bob", ip_b);
    let he = net.add_host("evil", ip_e);

    let qa = SimQuicTransport::bind(
        net.clone(),
        ha,
        SocketAddr::new(ip_a, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qb = SimQuicTransport::bind(
        net.clone(),
        hb,
        SocketAddr::new(ip_b, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();
    let qe = SimQuicTransport::bind(
        net.clone(),
        he,
        SocketAddr::new(ip_e, 4433),
        SimQuicConfig::default(),
    )
    .unwrap();

    let disc = MemDiscovery::default();
    let rng = net.fork_rng();
    let sa: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let sb: [u8; 32] = rng.random_bytes(32).try_into().unwrap();
    let se: [u8; 32] = rng.random_bytes(32).try_into().unwrap();

    let ta = tempfile::tempdir().unwrap();
    let tb = tempfile::tempdir().unwrap();
    let te = tempfile::tempdir().unwrap();
    let a = spawn_custom_peer(
        "alice",
        ha,
        disc.clone(),
        fast_node_config(ta.path()),
        sa,
        vec![(qa.clone(), qa.advertised_addresses())],
    )
    .await;
    let b = spawn_custom_peer(
        "bob",
        hb,
        disc.clone(),
        fast_node_config(tb.path()),
        sb,
        vec![(qb.clone(), qb.advertised_addresses())],
    )
    .await;
    let _evil = spawn_custom_peer(
        "evil",
        he,
        disc.clone(),
        fast_node_config(te.path()),
        se,
        vec![(qe.clone(), qe.advertised_addresses())],
    )
    .await;

    // 3 wrong code guesses burn the code over real QUIC + Noise XXpsk3.
    let code = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let mut wrong = code.clone();
    wrong.secret = "wrong-secret-phrase".into();
    for _ in 0..3 {
        assert!(a.node.pair_with_code(&wrong, &[]).await.is_err());
    }
    assert!(
        a.node.pair_with_code(&code, &[]).await.is_err(),
        "code should be burned"
    );

    // Valid code pairing succeeds and pins Bob's PeerId.
    let code2 = b.node.create_code(Duration::from_secs(60)).await.unwrap();
    let paired = a.node.pair_with_code(&code2, &[]).await.unwrap();
    assert_eq!(paired, b.node.peer_id());

    // An impostor address injected for Bob's PeerId is rejected at Noise identity verification.
    let evil_addr = qe.advertised_addresses()[0].clone();
    a.node.add_peer_address(b.node.peer_id(), evil_addr);
    let (src_path, expected) = write_compact_tree(&a.src_dir(), DEFAULT_CHUNK_SIZE as usize, &rng);
    let id = send_and_accept(&a, &b, &src_path, Duration::from_secs(30)).await;
    wait_status(
        &b.node,
        id,
        Duration::from_secs(60),
        "paired transfer complete",
        |t| t.status == Status::Completed,
    )
    .await;
    assert_received_tree_exact(&b.download_dir(), &expected);
}
