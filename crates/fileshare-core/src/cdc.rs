//! Where files are cut into chunks: where their content says so (FastCDC). What's
//! the same in two files, or in two places of one, gives the same chunks then,
//! also if something was put in before it.

use crate::{
    engine::fsio::{meanwhile, on_all_processors},
    manifest::{
        chunk_hash, read_full, Hash, DEFAULT_CHUNK_SIZE, MAX_CHUNKS, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE,
    },
    store::Bitmap,
    PROTOCOL_VERSION, PROTOCOL_VERSION_CDC, PROTOCOL_VERSION_CUTS,
};
use std::io::{self, Read};

/// How the files of a send are cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum How {
    /// As FileShare 0.2 can take it.
    Old,
    /// That too: all as long as they can be, for files that would have too many
    /// chunks otherwise.
    Equal,
    BySize,
    /// All are this long: for tests, where a few bytes are many chunks then.
    Each(u32),
}

/// How long chunks are, except for the last one of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    least: usize,
    /// Most are about that long, or somewhat longer.
    aim: usize,
    most: usize,
}

const KIB: usize = 1 << 10;

impl How {
    pub fn version(self) -> u16 {
        match self {
            Self::Equal => PROTOCOL_VERSION,
            Self::Old => PROTOCOL_VERSION_CDC,
            _ => PROTOCOL_VERSION_CUTS,
        }
    }

    /// For someone who may not know version 4, and files up to this size.
    pub fn for_whom(self, knows: bool, largest: u64) -> Self {
        match self {
            Self::BySize if !knows && largest > LARGE => Self::Equal,
            Self::BySize if !knows => Self::Old,
            how => how,
        }
    }

    /// Whether a file of this size can be offered.
    pub fn fits(self, size: u64) -> bool {
        most(self.version(), self.alone(), size) <= MAX_CHUNKS
    }

    /// Files up to this long are a single chunk.
    pub fn alone(self) -> u32 {
        match self {
            Self::Each(len) => len,
            Self::Equal => MAX_CHUNK_SIZE,
            _ => DEFAULT_CHUNK_SIZE,
        }
    }

    /// It has to be the same for the same file, or nothing would be found again.
    pub fn cut(self, size: u64) -> Cut {
        let alone = self.alone() as usize;
        let [least, aim, most] = match self {
            Self::Old => [16, 64, 256].map(|n| n * KIB),
            _ if size <= alone as u64 => [alone; 3],
            Self::Each(len) => [len as usize; 3],
            Self::BySize if size <= SMALL => [16, 64, 256].map(|n| n * KIB),
            Self::BySize if size <= LARGE => [256, 512, 1024].map(|n| n * KIB),
            // Or their hashes would fill the memory.
            Self::BySize | Self::Equal => [MAX_CHUNK_SIZE as usize; 3],
        };
        Cut { least, aim, most }
    }
}

/// How it's cut makes little difference then.
pub fn is_small(size: u64) -> bool {
    size <= SMALL
}

const SMALL: u64 = 1 << 30;
const LARGE: u64 = 1 << 40;

/// The shortest that chunks of a file can be, however its sender cuts it: that
/// limits how much its list takes.
pub fn least(version: u16, size: u64) -> u32 {
    match version {
        PROTOCOL_VERSION => MIN_CHUNK_SIZE,
        PROTOCOL_VERSION_CDC => 16 << 10,
        _ if size <= SMALL => 4 << 10,
        _ if size <= LARGE => 64 << 10,
        _ => MAX_CHUNK_SIZE,
    }
}

/// So a file of this size has no more than so many. In version 2 all are `each`
/// long.
pub fn most(version: u16, each: u32, size: u64) -> u64 {
    let least = match version {
        PROTOCOL_VERSION => each,
        _ => least(version, size),
    };
    size.div_ceil(least as u64)
}

/// Whether the next chunks of a file of this `size`, of which `known` bytes are
/// listed so far, can have these lengths. Then how much is.
pub fn fits(
    version: u16,
    size: u64,
    known: u64,
    mut lens: impl Iterator<Item = u32>,
) -> Option<u64> {
    let least = least(version, size);
    lens.try_fold(known, |known, len| {
        let known = known.checked_add(len as u64)?;
        // Only the last one is as short as it is.
        let least = if known == size { 1 } else { least };
        (known <= size && (least..=MAX_CHUNK_SIZE).contains(&len)).then_some(known)
    })
}

/// The chunks of a file: how long each is, and its hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Chunks {
    all: Vec<(u32, Hash)>,
    /// Where every 64th begins, and where the last one ends.
    starts: Vec<u64>,
}

impl Chunks {
    pub fn new(all: Vec<(u32, Hash)>) -> Self {
        let mut starts = Vec::with_capacity(all.len() / 64 + 2);
        let mut at = 0;
        for some in all.chunks(64) {
            starts.push(at);
            at += some.iter().map(|c| c.0 as u64).sum::<u64>();
        }
        starts.push(at);
        Self { all, starts }
    }

    /// What `data` is if it's cut like that. None if it isn't as long.
    pub fn of(data: &[u8], lens: impl IntoIterator<Item = u32>) -> Option<Self> {
        let mut rest = data;
        let all = lens.into_iter().map(|len| {
            let chunk = rest.split_off(..len as usize)?;
            Some((len, chunk_hash(chunk)))
        });
        let all = all.collect::<Option<_>>()?;
        rest.is_empty().then(|| Self::new(all))
    }

    pub fn list(&self) -> &[(u32, Hash)] {
        &self.all
    }

    pub fn count(&self) -> u64 {
        self.all.len() as u64
    }

    /// All together.
    pub fn bytes(&self) -> u64 {
        self.starts.last().copied().unwrap_or(0)
    }

    pub fn hash(&self, index: u64) -> Option<Hash> {
        self.all.get(usize::try_from(index).ok()?).map(|c| c.1)
    }

    /// Where it begins, its length and its hash.
    pub fn get(&self, index: u64) -> Option<(u64, u32, Hash)> {
        let at = usize::try_from(index).ok()?;
        let &(len, hash) = self.all.get(at)?;
        let before = &self.all[at / 64 * 64..at];
        let start = self.starts[at / 64] + before.iter().map(|c| c.0 as u64).sum::<u64>();
        Some((start, len, hash))
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, u32, Hash)> + '_ {
        self.all.iter().scan(0, |at, &(len, hash)| {
            let start = *at;
            *at += len as u64;
            Some((start, len, hash))
        })
    }

    /// How many bytes those `here` have.
    pub fn bytes_of(&self, here: &Bitmap) -> u64 {
        let words = self.all.chunks(64).zip(here.words());
        let some = words.zip(self.starts.windows(2));
        some.map(|((chunks, word), at)| match word.count_ones() as usize {
            0 => 0,
            n if n == chunks.len() => at[1] - at[0],
            _ => {
                let set = |(i, _): &(usize, _)| word >> i & 1 == 1;
                let set = chunks.iter().enumerate().filter(set);
                set.map(|(_, c)| c.0 as u64).sum()
            }
        })
        .sum()
    }
}

/// One entry for each byte there is: what follows on it looks like chance, but
/// is the same everywhere.
const GEAR: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut state = 0x5265_7374_6963_4344u64;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        table[i] = z;
        i += 1;
    }
    table
};

/// How many bytes decide whether there's a cut after them: each moves up by a bit
/// with every one that follows.
const SEEN: usize = u64::BITS as usize;

/// How much is searched by one processor at a time.
const SHARE: usize = 1 << 20;

/// How much is read before it's cut and hashed, by all processors at once.
const TOGETHER: usize = 16 << 20;

/// Less than that is done sooner than others could begin to help.
pub const LITTLE: usize = 8 << 20;

fn spread<T: Sync, R: Send>(bytes: usize, all: &[T], it: impl Fn(&T) -> R + Sync) -> Vec<R> {
    match bytes < LITTLE {
        true => all.iter().map(it).collect(),
        false => on_all_processors(all, it),
    }
}

/// Where a chunk may end, and whether also if it's shorter than most.
type Place = (usize, bool);

impl Cut {
    /// Cut what's read into chunks, about `size` bytes.
    pub fn read(self, read: impl Read + Send, size: u64) -> io::Result<Chunks> {
        let size = usize::try_from(size).unwrap_or(TOGETHER);
        // With one more it's seen at once that there's no more.
        self.read_by(read, size.saturating_add(1).min(TOGETHER))
    }

    fn read_by(self, mut read: impl Read + Send, room: usize) -> io::Result<Chunks> {
        let (mut buf, mut next, mut all) = (vec![0; room], Vec::new(), Vec::new());
        let (mut from, mut end) = (0, read_full(&mut read, &mut buf)?);
        // There's room for the start of a chunk whose end comes next.
        let before = self.most;
        loop {
            let last = end < buf.len();
            if !last && end - from < 2 * self.most {
                // A small one, that has grown.
                buf.resize(from + 2 * self.most, 0);
                end += read_full(&mut read, &mut buf[end..])?;
                continue;
            }
            let cut = || {
                let mut rest = &buf[from..end];
                let lens = self.pick(&self.places(rest), rest.len(), last);
                let take = |len| rest.split_off(..len).unwrap();
                let chunks: Vec<&[u8]> = lens.into_iter().map(take).collect();
                let hash = |chunk: &&[u8]| (chunk.len() as u32, chunk_hash(chunk));
                (spread(end - from, &chunks, hash), rest.len())
            };
            if last {
                all.extend(cut().0);
                return Ok(Chunks::new(all));
            }
            next.resize(before + room, 0);
            let (came, (some, held)) = meanwhile(|| read_full(&mut read, &mut next[before..]), cut);
            all.extend(some);
            next[before - held..before].copy_from_slice(&buf[end - held..end]);
            (from, end) = (before - held, before + came?);
            std::mem::swap(&mut buf, &mut next);
        }
    }

    /// The same for what's in memory.
    pub fn bytes(self, data: &[u8]) -> Chunks {
        self.read(data, data.len() as u64)
            .expect("memory can be read")
    }

    /// Where the content says that a chunk may end.
    fn places(self, data: &[u8]) -> Vec<Place> {
        if self.least == self.most {
            return Vec::new();
        }
        debug_assert!(self.least >= SEEN);
        let bits = self.aim.ilog2();
        // It's less likely before it's as long as it should be, and more so
        // after that: more of them are about that long then.
        let [rare, often] = [bits + 1, bits - 1].map(|n| u64::MAX << (u64::BITS - n));
        let shares: Vec<usize> = (0..data.len()).step_by(SHARE).collect();
        let found = spread(data.len(), &shares, |&from| {
            let to = data.len().min(from + SHARE);
            let next = |sum: u64, b: &u8| (sum << 1).wrapping_add(GEAR[*b as usize]);
            let mut sum = data[from.saturating_sub(SEEN)..from].iter().fold(0, next);
            let mut found = Vec::new();
            for (at, b) in (from + 1..).zip(&data[from..to]) {
                sum = next(sum, b);
                if sum & often == 0 {
                    found.push((at, sum & rare == 0));
                }
            }
            found
        });
        found.concat()
    }

    /// The lengths of the chunks up to `end`, or as far as it's known without
    /// what follows if that isn't the `last` of it.
    fn pick(self, mut places: &[Place], end: usize, last: bool) -> Vec<usize> {
        let (mut from, mut all) = (0, Vec::new());
        while from < end && (last || end - from >= self.most) {
            let most = end.min(from + self.most);
            let short = places.partition_point(|p| p.0 <= from + self.least);
            places = &places[short..];
            let ends = |p: &&Place| p.1 || p.0 > from + self.aim;
            let first = places.iter().find(ends).map_or(most, |p| p.0.min(most));
            all.push(first - from);
            from = first;
        }
        all
    }
}

/// What a file's list of chunks has to hash to.
pub fn cdc_file_root(chunks: &[(u32, Hash)]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("fileshare v3 cdc file root\0");
    for (len, hash) in chunks {
        h.update(&len.to_le_bytes());
        h.update(hash);
    }
    *h.finalize().as_bytes()
}

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Wherever the content says that chunks may end: they're all of the file,
    /// none is too long, and only the last one is shorter than the shortest.
    /// And if more follows, not more is left over than fits into one.
    #[kani::proof]
    #[kani::unwind(8)]
    fn chunks_are_all_of_the_file() {
        let cut = Cut {
            least: 2,
            aim: 3,
            most: 5,
        };
        let places: [Place; 4] = kani::any();
        kani::assume(places.windows(2).all(|p| p[0].0 < p[1].0));
        let (end, last): (usize, bool) = kani::any();
        kani::assume(end <= 12 && places.iter().all(|p| p.0 <= end));
        let all = cut.pick(&places, end, last);
        let sum: usize = all.iter().sum();
        if last {
            assert_eq!(sum, end);
        } else {
            assert!(sum <= end && end - sum < cut.most);
        }
        for (n, len) in all.iter().enumerate() {
            assert!(*len > 0 && *len <= cut.most);
            assert!(*len >= cut.least || last && n + 1 == all.len());
        }
    }

    /// A list that's taken is all of its file, or goes on, and it's never longer
    /// than the least length allows.
    #[kani::proof]
    #[kani::unwind(5)]
    fn a_list_has_an_end() {
        let (version, size, known): (u16, u64, u64) = kani::any();
        let lens: [u32; 3] = kani::any();
        kani::assume(known <= size);
        let Some(then) = fits(version, size, known, lens.into_iter()) else {
            return;
        };
        assert!(then <= size && then > known);
        let least = least(version, size) as u64;
        assert!(then == size || then - known >= least * lens.len() as u64);
        assert!(then - known > least * (lens.len() as u64 - 1));
        assert!(known > 0 || lens.len() as u64 <= most(version, MIN_CHUNK_SIZE, size));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn noise(len: usize) -> Vec<u8> {
        let mut s = 0x1234_5678_9abc_def0u64;
        let next = |_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 32) as u8
        };
        (0..len).map(next).collect()
    }

    /// What can be offered to one that knows version 4 can be to all.
    #[test]
    fn any_file_can_be_offered_to_all() {
        let sizes = [0, 1, SMALL, LARGE, LARGE + 1, 2 * LARGE + 1, 128 * LARGE];
        for size in sizes {
            for knows in [true, false] {
                let how = How::BySize.for_whom(knows, size);
                assert!(how.fits(size), "{how:?} {size}");
            }
        }
        for knows in [true, false] {
            assert!(!How::BySize.for_whom(knows, u64::MAX).fits(u64::MAX));
        }
    }

    fn lens(chunks: &Chunks) -> Vec<u32> {
        chunks.list().iter().map(|c| c.0).collect()
    }

    /// The first place where it may be cut, looked for as if there was nothing
    /// else in the world.
    fn alone(cut: Cut, data: &[u8]) -> usize {
        let bits = cut.aim.ilog2();
        for at in cut.least + 1..=cut.most.min(data.len()) {
            let of = data[at - SEEN..at].iter();
            let sum = of.fold(0u64, |s, b| (s << 1).wrapping_add(GEAR[*b as usize]));
            let zeros = if at <= cut.aim { bits + 1 } else { bits - 1 };
            if sum.leading_zeros() >= zeros {
                return at;
            }
        }
        cut.most.min(data.len())
    }

    /// Reads as little at a time as these say, in turn, and is interrupted.
    struct Slow<'a>(&'a [u8], std::iter::Cycle<std::vec::IntoIter<usize>>);

    impl Read for Slow<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.1.next().unwrap() {
                0 => Err(io::ErrorKind::Interrupted.into()),
                n => {
                    let n = n.min(buf.len());
                    self.0.read(&mut buf[..n])
                }
            }
        }
    }

    /// However a file is read, and however much of it at once: its chunks are all
    /// of it, and each ends at the first place where it can.
    #[test]
    fn files_are_cut_the_same_however_they_are_read() {
        let data = noise(3000);
        let mut cuts = HashSet::new();
        for [least, aim, most] in [[64, 100, 200], [64, 64, 300], [100, 100, 100]] {
            let cut = Cut { least, aim, most };
            for len in (0..700).chain([1500, 3000]) {
                let file = &data[..len];
                let all = cut.bytes(file);
                let mut at = 0;
                for (start, len, hash) in all.iter() {
                    let here = &file[at..][..len as usize];
                    assert_eq!((start, hash), (at as u64, chunk_hash(here)));
                    assert_eq!(len as usize, alone(cut, &file[at..]));
                    at += len as usize;
                    cuts.insert(len);
                }
                assert_eq!((at, all.bytes()), (len, len as u64));
                for room in [0, 401, 500, 2000] {
                    for sizes in [vec![100, 0, 7], vec![5000]] {
                        let read = Slow(file, sizes.into_iter().cycle());
                        assert_eq!(cut.read_by(read, room).unwrap(), all, "{len} {room}");
                    }
                }
            }
        }
        assert!(cuts.len() > 100, "{}", cuts.len());
    }

    /// FileShare 0.2 cuts what's in its mailbox once more, and has to find the
    /// same.
    #[test]
    fn the_same_as_ever() {
        let all = How::Old.cut(0).bytes(&noise(3 << 20));
        assert_eq!(all.count(), 41);
        assert_eq!(lens(&all)[..4], [103347, 71178, 80184, 135911]);
        let root = data_encoding::HEXLOWER.encode(&cdc_file_root(all.list()));
        let ever = "5e115cb84b225db5530ace3a54759ea0a1fa8da9121cd1ee376dea557ea76bea";
        assert_eq!(root, ever);
    }

    /// What's made can be taken, whatever the size.
    #[test]
    fn what_is_made_fits() {
        for how in [How::Old, How::BySize] {
            for size in [0, SMALL, SMALL + 1, LARGE, LARGE + 1, u64::MAX] {
                let (cut, least) = (how.cut(size), least(how.version(), size));
                assert!(cut.least >= least as usize && cut.most <= MAX_CHUNK_SIZE as usize);
                assert!(cut.least <= cut.aim && cut.aim <= cut.most);
            }
            let all = how.cut(3 << 20).bytes(&noise(3 << 20));
            let fits = |size, some: &[u32]| fits(how.version(), size, 0, some.iter().copied());
            assert_eq!(fits(3 << 20, &lens(&all)), Some(3 << 20));
            for bad in [&[0][..], &[1, 1], &[4000, 5000], &[3 << 20], &[5000]] {
                let size = if bad == [5000] { 4999 } else { 3 << 20 };
                assert_eq!(fits(size, bad), None, "{bad:?}");
            }
        }
    }

    #[test]
    fn what_comes_first_changes_little() {
        let (file, cut) = (noise(768 << 10), How::BySize.cut(SMALL));
        let more = [&file[1000..1137], &file].concat();
        let hashes = |data: &[u8]| -> HashSet<Hash> {
            let all = cut.bytes(data);
            all.list().iter().map(|c| c.1).collect()
        };
        let (before, after) = (hashes(&file), hashes(&more));
        assert!(before.len() > 5 && before.difference(&after).count() <= 1);
    }

    /// Where each begins, and how much some have, for every number of chunks up
    /// to a few times 64.
    #[test]
    fn places_and_bytes() {
        for n in 0..200usize {
            let all = Chunks::new((0..n).map(|i| (i as u32 + 1, [i as u8; 32])).collect());
            let simple: Vec<_> = all.iter().collect();
            let one = |i: usize| all.get(i as u64);
            assert_eq!((0..n).filter_map(one).collect::<Vec<_>>(), simple);
            assert_eq!((one(n), one(usize::MAX)), (None, None));
            assert_eq!(all.bytes(), simple.iter().map(|c| c.1 as u64).sum::<u64>());
            for some in [1, 2, 3, 64, 100, 1000] {
                let mut here = Bitmap::new(n as u64);
                (0..n as u64)
                    .filter(|i| i % some != 1)
                    .for_each(|i| here.set(i));
                let bytes = here.ones().map(|i| i + 1).sum::<u64>();
                assert_eq!(all.bytes_of(&here), bytes, "{n} {some}");
            }
        }
    }
}
