//! What a transfer costs: it may take more of everything if it's larger, but
//! not more for each chunk.

use super::*;
use crate::PROTOCOL_VERSION_CUTS;
use proptest::prelude::*;

const SIZE: u32 = manifest::MIN_CHUNK_SIZE;

/// The list of a file's chunks came.
fn listed(t: &mut Transfer, file: usize, all: Arc<Chunks>) {
    t.files[file].as_mut().unwrap().bitmap = Bitmap::new(all.count());
    t.chunks[file] = Some(all);
}

/// Something to receive: one file of so many chunks, where the last `new` are
/// each something else and all others the same.
fn mostly_the_same(chunks: u64, new: u64) -> (Transfer, tempfile::TempDir) {
    let (dir, me) = (tempfile::tempdir().unwrap(), Identity::generate());
    let hash = |i: u64| manifest::chunk_hash(&i.to_le_bytes());
    let all = (0..chunks).map(|i| (SIZE, hash(i.saturating_sub(chunks - new - 1))));
    let (all, size) = (Chunks::new(all.collect()), chunks * SIZE as u64);
    let mut m = Manifest::new(&me, PROTOCOL_VERSION_CUTS, None, SIZE, None);
    m.files.push(FileEntry {
        path: "image".into(),
        size,
        root: manifest::root(PROTOCOL_VERSION_CUTS, SIZE, size, all.list()),
        mode: None,
        mtime: None,
        mime: None,
    });
    let signed = m.sign(&me).unwrap();
    let mut t = Transfer::new(TransferRecord::incoming(&m), m, signed, &Arc::default());
    t.take(vec![0], (dir.path().into(), true));
    listed(&mut t, 0, Arc::new(all));
    (t, dir)
}

/// How often the next chunks were looked for until all were here, how many
/// chunks were looked at for that, and how often until all new ones were.
fn get_all(chunks: u64, new: u64) -> (u64, u64, u64) {
    let (mut t, dir) = mostly_the_same(chunks, new);
    let cfg = NodeConfig::new(dir.path(), dir.path());
    let (mut rounds, mut looked, mut found) = (0, 0, 0);
    while !t.files[0].as_ref().unwrap().bitmap.is_full() {
        let mut lanes = [Lane::new(0, &Speed::default(), Instant::now(), 0, 0)];
        lanes[0].rate = Some(1e9);
        let (mut room, mut asked) = (Allow::MOST, 0);
        t.pump(&cfg, &mut lanes, None, &mut room, &mut asked, (None, false));
        (rounds, looked) = (rounds + 1, looked + t.looked);
        assert!(t.looked <= 2 * LOOK as u64 + 1024, "{}", t.looked);
        let came = std::mem::take(&mut t.inflight);
        let came = came.keys().copied();
        let came: Vec<_> = came.chain(t.copies.drain(..).map(|c| (c.0, c.1))).collect();
        for (_, i) in came {
            let rf = t.files[0].as_mut().unwrap();
            rf.bitmap.set(i);
            let hash = t.chunk(0, i).unwrap().2;
            t.have_at.entry(hash).or_insert((0, i));
        }
        let rf = t.files[0].as_ref().unwrap();
        if (chunks - new..chunks).all(|i| rf.bitmap.get(i)) && found == 0 {
            found = rounds;
        }
    }
    (rounds, looked, found)
}

/// An image that's mostly empty: it's mostly copied, and looked at only so much
/// for each chunk however large it is. And what's to be fetched is found while
/// others are copied.
#[test]
fn much_of_the_same() {
    let (some, many) = (get_all(200_000, 1000), get_all(400_000, 1000));
    for (rounds, looked, found) in [some, many] {
        println!("{rounds} rounds, {looked} looked at, all new ones after {found}");
        assert!(found < rounds / 2);
    }
    assert!(many.1 < 3 * some.1, "{some:?} {many:?}");
}

/// It asks for the next few before all it asked for is here, also if it has to share
/// what there's room for with many.
#[test]
fn a_small_share_is_no_reason_to_wait() {
    let (mut t, dir) = mostly_the_same(4000, 3999);
    let cfg = NodeConfig::new(dir.path(), dir.path());
    let share = t.ahead(&cfg) / 16;
    for _ in 0..20 {
        let mut lanes = [Lane::new(0, &Speed::default(), Instant::now(), 0, 0)];
        lanes[0].rate = Some(1e9);
        let mut room = Allow {
            bytes: share - t.load(),
            ..Allow::MOST
        };
        t.pump(&cfg, &mut lanes, None, &mut room, &mut 0, (None, false));
        assert!(t.load() >= share, "{} of {share}", t.load());
        let half: Vec<_> = t.inflight.keys().copied().collect();
        for (_, i) in half.iter().take(half.len() / 2) {
            t.inflight.remove(&(0, *i));
            t.files[0].as_mut().unwrap().bitmap.set(*i);
        }
    }
}

/// The chunks of a file that's this large.
fn all_of(size: u64) -> Arc<Chunks> {
    let lens = (0..size.div_ceil(SIZE as u64)).map(|i| (size - i * SIZE as u64).min(SIZE as u64));
    Arc::new(Chunks::new(lens.map(|len| (len as u32, [0; 32])).collect()))
}

/// Files of so many bytes to receive, with some of the chunks here and on their
/// way.
fn some_of(files: &[(u64, u8)], seed: u64) -> Transfer {
    let me = Identity::generate();
    let mut m = Manifest::new(&me, PROTOCOL_VERSION_CUTS, None, SIZE, None);
    m.files.extend(files.iter().map(|&(size, _)| FileEntry {
        path: "file".into(),
        size,
        root: [0; 32],
        mode: None,
        mtime: None,
        mime: None,
    }));
    let signed = m.sign(&me).unwrap();
    let mut t = Transfer::new(TransferRecord::incoming(&m), m, signed, &Arc::default());
    let dir = tempfile::tempdir().unwrap();
    let all = (0..files.len() as u32).collect();
    t.take(all, (dir.path().into(), true));
    for (f, &(size, _)) in files.iter().enumerate() {
        listed(&mut t, f, all_of(size));
    }
    let pick = |f: u32, i: u64| manifest::chunk_hash(format!("{seed} {f} {i}").as_bytes());
    for (f, &(_, how)) in (0..).zip(files) {
        let count = t.file_chunk_count(f as usize).unwrap();
        match how {
            0 => t.rec.finished[f as usize] = Some("there".into()),
            1 => _ = t.rec.failed.insert(f, "gone".into()),
            _ => {}
        }
        for i in (0..count).filter(|_| how > 1) {
            let [here, copied, comes, ..] = pick(f, i);
            if here % how == 0 {
                t.files[f as usize].as_mut().unwrap().bitmap.set(i);
                let all = t.deduped[f as usize].get_or_insert_with(|| Bitmap::new(count));
                (0..count)
                    .filter(|n| *n == i && copied % 9 == 0)
                    .for_each(|n| all.set(n));
            } else if comes % 7 == 0 {
                let at = Instant::now();
                let (sess, until) = (0, at);
                let len = t.chunk(f as usize, i).unwrap().1 as u64;
                t.inflight.insert(
                    (f, i),
                    InFlight {
                        at,
                        sess,
                        until,
                        due: at,
                        waited: Duration::ZERO,
                        who: t.rec.peer,
                        len,
                    },
                );
            }
        }
    }
    t
}

/// What a map shows, as it's meant: each chunk is in all cells that some of it
/// is in.
fn drawn(t: &Transfer) -> (Vec<u8>, Vec<u8>) {
    let sizes = || t.manifest.files.iter().map(|f| f.size);
    let total: u64 = sizes().sum();
    let n = total.div_ceil(64 << 10).min(512);
    let mut cells = vec![(0, 0, 0); n as usize];
    let mut off = 0;
    for (f, size) in sizes().enumerate() {
        for i in 0..t.file_chunk_count(f).unwrap() {
            let (at, len, _) = t.chunk(f, i).unwrap();
            let cell = |at: u64| (at as u128 * n as u128 / total as u128) as usize;
            let (key, whole) = ((f as u32, i), t.rec.finished[f].is_some());
            let is = |all: &Option<Bitmap>| all.as_ref().is_some_and(|b| b.get(i));
            let here = whole || t.files[f].as_ref().is_some_and(|rf| rf.bitmap.get(i));
            for (have, all, flags) in &mut cells[cell(off + at)..=cell(off + at + len as u64 - 1)] {
                *have += u64::from(here);
                *all += 1;
                *flags |= MAP_IN_FLIGHT * u8::from(t.inflight.contains_key(&key));
                *flags |= MAP_DEDUP * u8::from(is(&t.deduped[f]));
                *flags |= MAP_FAILED * u8::from(t.rec.failed.contains_key(&key.0));
            }
        }
        off += size;
    }
    let share = |&(have, all, _): &(u64, u64, u8)| (have * 255).checked_div(all).unwrap_or(0) as u8;
    (
        cells.iter().map(share).collect(),
        cells.iter().map(|c| c.2).collect(),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]
    #[test]
    fn a_map_shows_every_chunk(
        files in prop::collection::vec((0u64..3_000_000, 0u8..5), 1..9),
        seed in any::<u64>(),
    ) {
        let t = some_of(&files, seed);
        let map = t.map();
        prop_assert_eq!((map.done, map.flags), drawn(&t));
    }
}

/// It's drawn again and again while someone looks, and all else waits for it.
#[test]
fn a_map_takes_no_longer_for_more() {
    let t = some_of(&[(1 << 34, 1)], 0);
    let began = std::time::Instant::now();
    let map = t.map();
    let took = began.elapsed();
    println!("{} chunks: {took:?}", map.chunks);
    assert!(took < Duration::from_secs(1), "{took:?}");
}
