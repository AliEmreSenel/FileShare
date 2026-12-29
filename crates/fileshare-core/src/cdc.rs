//! Where files are cut into pieces: where their content says so (FastCDC). What's the same in two
//! files, or in two places of one, gives the same pieces then, also if something was put in before it.

use crate::{
    engine::fsio::on_all_processors,
    manifest::{chunk_hash, Hash, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE},
};

/// What something is made of: how long each piece is, and its hash.
pub type Cuts = Vec<(u32, Hash)>;

/// How files are cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    BySize,
    /// All pieces are this long: for tests, where a few bytes are many then.
    Each(u32),
}

/// How long pieces are, except for the last one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut {
    least: usize,
    /// Most are about that long, or somewhat longer.
    aim: usize,
    most: usize,
}

const KIB: usize = 1 << 10;

impl How {
    /// It has to be the same for the same file, or nothing would be found again.
    pub fn cut(self, size: u64) -> Cut {
        let alone = DEFAULT_CHUNK_SIZE as usize;
        let [least, aim, most] = match self {
            Self::Each(len) => [len as usize; 3],
            Self::BySize if size <= alone as u64 => [alone; 3],
            Self::BySize if size <= SMALL => [16, 64, 256].map(|n| n * KIB),
            Self::BySize if size <= LARGE => [256, 512, 1024].map(|n| n * KIB),
            Self::BySize => [MAX_CHUNK_SIZE as usize; 3],
        };
        Cut { least, aim, most }
    }
}

const SMALL: u64 = 1 << 30;
const LARGE: u64 = 1 << 40;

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
    /// Cut this, and hash each piece.
    pub fn bytes(self, data: &[u8]) -> Cuts {
        let mut rest = data;
        let lens = self.pick(&self.places(data), data.len());
        let pieces = lens.into_iter().filter_map(|len| rest.split_off(..len));
        let pieces: Vec<&[u8]> = pieces.collect();
        spread(data.len(), &pieces, |piece| {
            (piece.len() as u32, chunk_hash(piece))
        })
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

    /// The lengths of the pieces up to `end`.
    fn pick(self, mut places: &[Place], end: usize) -> Vec<usize> {
        let (mut from, mut all) = (0, Vec::new());
        while from < end {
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

/// What's proven of the above: see `formal/README.md`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Only the last piece of a file is shorter than the shortest. So whatever is asked about at once,
    /// it's never made of more pieces than are said at once.
    #[kani::proof]
    fn there_are_never_too_many() {
        use crate::wire::{MAX_CUTS, MAX_FILES, MAX_WINDOW};
        let cut = How::BySize.cut(kani::any());
        assert!(0 < cut.least && cut.least <= cut.most && cut.most <= MAX_CHUNK_SIZE as usize);
        let whole = MAX_WINDOW / cut.least as u64;
        assert!(whole + MAX_FILES <= MAX_CUTS as u64);
        kani::cover!(cut.least < cut.most, "it's cut by what's in it");
    }

    /// Wherever the content says that pieces may end: they're all there is, none is too long, and
    /// only the last one is shorter than the shortest.
    #[kani::proof]
    #[kani::unwind(8)]
    fn pieces_are_all_there_is() {
        let cut = Cut {
            least: 2,
            aim: 3,
            most: 5,
        };
        let places: [Place; 4] = kani::any();
        kani::assume(places.windows(2).all(|p| p[0].0 < p[1].0));
        let end: usize = kani::any();
        kani::assume(end <= 12 && places.iter().all(|p| p.0 <= end));
        let all = cut.pick(&places, end);
        assert_eq!(all.iter().sum::<usize>(), end);
        for (n, len) in all.iter().enumerate() {
            assert!(*len > 0 && *len <= cut.most);
            assert!(*len >= cut.least || n + 1 == all.len());
        }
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

    /// However it's searched: the pieces are all of it, and each ends at the first place where it can.
    #[test]
    fn each_ends_where_it_can_first() {
        let data = noise(3000);
        let mut cuts = HashSet::new();
        for [least, aim, most] in [[64, 100, 200], [64, 64, 300], [100, 100, 100]] {
            let cut = Cut { least, aim, most };
            for len in (0..700).chain([1500, 3000]) {
                let (file, mut at) = (&data[..len], 0);
                for (len, hash) in cut.bytes(file) {
                    let here = &file[at..][..len as usize];
                    assert_eq!(hash, chunk_hash(here));
                    assert_eq!(len as usize, alone(cut, &file[at..]));
                    at += len as usize;
                    cuts.insert(len);
                }
                assert_eq!(at, len);
            }
        }
        assert!(cuts.len() > 100, "{}", cuts.len());
    }

    #[test]
    fn the_same_as_ever() {
        // More than one processor looks at that.
        let all = How::BySize.cut(SMALL).bytes(&noise(9 << 20));
        let lens: Vec<_> = all.iter().take(4).map(|c| c.0).collect();
        assert_eq!(lens, [103347, 71178, 80184, 135911]);
        for size in [0, SMALL, SMALL + 1, LARGE, LARGE + 1, u64::MAX] {
            let Cut { least, aim, most } = How::BySize.cut(size);
            assert!(least <= aim && aim <= most && most <= MAX_CHUNK_SIZE as usize);
        }
    }

    #[test]
    fn what_comes_first_changes_little() {
        let (file, cut) = (noise(768 << 10), How::BySize.cut(SMALL));
        let more = [&file[1000..1137], &file].concat();
        let hashes = |data: &[u8]| cut.bytes(data).iter().map(|c| c.1).collect::<HashSet<_>>();
        let (before, after) = (hashes(&file), hashes(&more));
        assert!(before.len() > 5 && before.difference(&after).count() <= 1);
    }
}
