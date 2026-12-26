//! What a transfer costs: it may take more of everything if it's larger, but
//! not more for each chunk.

use super::*;
use crate::store::FsStore;

const SIZE: u32 = manifest::MIN_CHUNK_SIZE;

/// Something to receive: one file of so many chunks, where the last `new` are
/// each something else and all others the same.
fn mostly_the_same(chunks: u64, new: u64) -> (Transfer, tempfile::TempDir) {
    let (dir, me) = (tempfile::tempdir().unwrap(), Identity::generate());
    let hash = |i: u64| manifest::chunk_hash(&i.to_le_bytes());
    let hashes: Vec<_> = (0..chunks)
        .map(|i| hash(i.saturating_sub(chunks - new - 1)))
        .collect();
    let mut m = Manifest::new(&me, PROTOCOL_VERSION, None, SIZE, None);
    m.files.push(FileEntry {
        path: "image".into(),
        size: chunks * SIZE as u64,
        root: manifest::file_root(SIZE, chunks * SIZE as u64, &hashes),
        mode: None,
        mtime: None,
        mime: None,
    });
    let signed = m.sign(&me).unwrap();
    let mut t = Transfer::new(TransferRecord::incoming(&m), m, signed);
    let store = FsStore::open(dir.path()).unwrap();
    t.take(vec![0], (dir.path().into(), true), &store);
    let rf = t.files[0].as_mut().unwrap();
    rf.hashes = Some(hashes);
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
        let (mut room, mut asked) = (usize::MAX, 0);
        t.pump(&cfg, true, &mut lanes, None, &mut room, &mut asked);
        (rounds, looked) = (rounds + 1, looked + t.looked);
        assert!(t.looked <= 2 * LOOK as u64 + 1024, "{}", t.looked);
        let came = std::mem::take(&mut t.inflight).into_keys();
        let came: Vec<_> = came.chain(t.copies.drain(..).map(|c| (c.0, c.1))).collect();
        for (_, i) in came {
            let rf = t.files[0].as_mut().unwrap();
            rf.bitmap.set(i);
            let hash = rf.hashes.as_ref().unwrap()[i as usize];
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
