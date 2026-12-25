//! FastCDC content-defined chunking (`v3` protocol).
//!
//! Uses a deterministic 256-entry Gear table with normalized cutpoint masks
//! between [`CDC_MIN_SIZE`] and [`CDC_MAX_SIZE`] so small edits/insertions only
//! change nearby chunk boundaries while leaving the rest of the file
//! deduplicable.

use crate::manifest::{chunk_hash, read_full, Hash};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub const CDC_MIN_SIZE: u32 = 16 * 1024;
pub const CDC_AVG_SIZE: u32 = 64 * 1024;
pub const CDC_MAX_SIZE: u32 = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkDesc {
    pub offset: u64,
    pub len: u32,
    pub hash: Hash,
}

const fn gen_gear_table() -> [u64; 256] {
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
}

const GEAR: [u64; 256] = gen_gear_table();

#[inline]
const fn high_mask(bits: usize) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else if bits == 0 {
        0
    } else {
        u64::MAX << (64 - bits)
    }
}

/// Find the next chunk boundary in `buf` (guaranteed `1..=buf.len().min(max)`).
fn find_cut(buf: &[u8], min: usize, avg: usize, max: usize) -> usize {
    if buf.len() <= min {
        return buf.len();
    }
    let limit = buf.len().min(max);
    let norm = avg.min(limit);
    let bits = avg.max(2).ilog2() as usize;
    let mask_s = high_mask(bits.saturating_add(1).min(63));
    let mask_l = high_mask(bits.saturating_sub(1).max(1));

    let mut fp: u64 = 0;
    let mut pos = min;
    // Fast-forward Gear state over the 64-byte tail of the minimum window so
    // `fp` only depends on recent bytes (left-shifts forget everything >64 B old).
    let warmup_start = min.saturating_sub(64);
    for &b in &buf[warmup_start..min] {
        fp = (fp << 1).wrapping_add(GEAR[b as usize]);
    }
    while pos < norm {
        fp = (fp << 1).wrapping_add(GEAR[buf[pos] as usize]);
        pos += 1;
        if (fp & mask_s) == 0 {
            return pos;
        }
    }
    while pos < limit {
        fp = (fp << 1).wrapping_add(GEAR[buf[pos] as usize]);
        pos += 1;
        if (fp & mask_l) == 0 {
            return pos;
        }
    }
    limit
}

fn normalize_params(min: usize, avg: usize, max: usize) -> (usize, usize, usize) {
    let min = min.max(1);
    let max = max.max(min);
    let avg = avg.clamp(min, max);
    (min, avg, max)
}

/// Split `data` into content-defined chunks.
pub fn chunk_bytes(data: &[u8], min: usize, avg: usize, max: usize) -> Vec<ChunkDesc> {
    let (min, avg, max) = normalize_params(min, avg, max);
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let len = find_cut(&data[off..], min, avg, max);
        let slice = &data[off..off + len];
        out.push(ChunkDesc {
            offset: off as u64,
            len: len as u32,
            hash: chunk_hash(slice),
        });
        off += len;
    }
    out
}

/// Stream `reader` into content-defined chunks with the same cutpoints as
/// [`chunk_bytes`].
pub fn chunk_reader<R: Read>(
    mut reader: R,
    min: usize,
    avg: usize,
    max: usize,
) -> io::Result<Vec<ChunkDesc>> {
    let (min, avg, max) = normalize_params(min, avg, max);
    let mut buf = Vec::with_capacity(max * 2);
    let mut tmp = vec![0u8; max.max(64 * 1024)];
    let mut eof = false;
    let mut out = Vec::new();
    let mut offset = 0u64;

    loop {
        if !eof && buf.len() < max {
            let n = read_full(&mut reader, &mut tmp)?;
            eof = n < tmp.len();
            buf.extend_from_slice(&tmp[..n]);
        }
        if buf.is_empty() {
            break;
        }
        let len = find_cut(&buf, min, avg, max);
        let hash = chunk_hash(&buf[..len]);
        out.push(ChunkDesc {
            offset,
            len: len as u32,
            hash,
        });
        offset += len as u64;
        buf.drain(..len);
    }
    Ok(out)
}

/// Convenience wrapper for chunking an on-disk file.
pub fn chunk_file(
    path: &Path,
    min: usize,
    avg: usize,
    max: usize,
) -> io::Result<(u64, Vec<ChunkDesc>)> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    let chunks = chunk_reader(f, min, avg, max)?;
    Ok((size, chunks))
}

/// Domain-separated root hash committing to every `(len, hash)` pair in order.
pub fn cdc_file_root(chunks: &[ChunkDesc]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("fileshare v3 cdc file root\0");
    for c in chunks {
        h.update(&c.len.to_le_bytes());
        h.update(&c.hash);
    }
    *h.finalize().as_bytes()
}

/// Identical root calculation from `(len, hash)` wire pairs.
pub fn cdc_file_root_from_pairs(chunks: &[(u32, Hash)]) -> Hash {
    let mut h = blake3::Hasher::new_derive_key("fileshare v3 cdc file root\0");
    for (len, hash) in chunks {
        h.update(&len.to_le_bytes());
        h.update(hash);
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::io::Cursor;

    fn pseudo_bytes(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut s = 0x1234_5678_9abc_def0u64;
        for _ in 0..len {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            out.push((s >> 32) as u8);
        }
        out
    }

    #[test]
    fn gear_table_has_unique_nonzero_entries() {
        let uniq: HashSet<u64> = GEAR.into_iter().collect();
        assert_eq!(uniq.len(), 256);
        assert!(!uniq.contains(&0));
    }

    #[test]
    fn chunk_bytes_and_reader_are_identical_and_bounded() {
        let data = pseudo_bytes(512 * 1024 + 777);
        let a = chunk_bytes(
            &data,
            CDC_MIN_SIZE as usize,
            CDC_AVG_SIZE as usize,
            CDC_MAX_SIZE as usize,
        );
        let b = chunk_reader(
            Cursor::new(&data),
            CDC_MIN_SIZE as usize,
            CDC_AVG_SIZE as usize,
            CDC_MAX_SIZE as usize,
        )
        .unwrap();
        assert_eq!(a, b);
        assert_eq!(
            cdc_file_root(&a),
            cdc_file_root_from_pairs(&a.iter().map(|c| (c.len, c.hash)).collect::<Vec<_>>())
        );

        let mut rebuilt = Vec::with_capacity(data.len());
        for (idx, c) in a.iter().enumerate() {
            assert!(c.len <= CDC_MAX_SIZE);
            if idx + 1 < a.len() {
                assert!(c.len >= CDC_MIN_SIZE);
            }
            rebuilt.extend_from_slice(&data[c.offset as usize..c.offset as usize + c.len as usize]);
        }
        assert_eq!(rebuilt, data);
        assert!(chunk_bytes(
            &[],
            CDC_MIN_SIZE as usize,
            CDC_AVG_SIZE as usize,
            CDC_MAX_SIZE as usize
        )
        .is_empty());
    }

    /// Reads as little at a time as `sizes` say, in turn, and is interrupted.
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

    /// Every file of up to 9 bytes of three kinds, however it's read: the
    /// chunks are all of it, in order, neither too short nor too long, and the
    /// rest of a file is cut the same whatever was before it.
    #[test]
    fn files_are_cut_the_same_however_they_are_read() {
        // One after which a cut is likely, one where it isn't, and another.
        let bytes: Vec<u8> = [0u64, 7, 2]
            .map(|top| (0..=255).find(|b| GEAR[*b as usize] >> 61 == top).unwrap())
            .into();
        let mut files = vec![Vec::new()];
        let mut cuts = HashSet::new();
        while let Some(file) = files.pop() {
            for (min, avg, max) in [(1, 4, 6), (2, 4, 4), (3, 3, 3), (2, 8, 5)] {
                let all = chunk_bytes(&file, min, avg, max);
                let mut at = 0;
                for (n, c) in all.iter().enumerate() {
                    let end = at + c.len as usize;
                    assert_eq!((c.offset, c.hash), (at as u64, chunk_hash(&file[at..end])));
                    let last = n + 1 == all.len();
                    assert!(c.len as usize <= max && c.len > 0);
                    assert!(c.len as usize >= min || last);
                    at = end;
                }
                assert_eq!(at, file.len());
                for sizes in [vec![1], vec![2, 0, 1], vec![100]] {
                    let read = Slow(&file, sizes.into_iter().cycle());
                    assert_eq!(chunk_reader(read, min, avg, max).unwrap(), all);
                }
                if let Some(first) = all.first() {
                    let rest = chunk_bytes(&file[first.len as usize..], min, avg, max);
                    let lens =
                        |c: &[ChunkDesc]| c.iter().map(|c| (c.len, c.hash)).collect::<Vec<_>>();
                    assert_eq!(lens(&rest), lens(&all[1..]));
                    cuts.insert((min, first.len));
                }
            }
            if file.len() < 9 {
                files.extend(bytes.iter().map(|b| [&file[..], &[*b]].concat()));
            }
        }
        assert!(cuts.len() > 10, "{cuts:?}");
    }

    #[test]
    fn prepending_bytes_preserves_most_chunks() {
        let orig = pseudo_bytes(768 * 1024);
        let mut shifted = pseudo_bytes(137);
        shifted.extend_from_slice(&orig);

        let c1 = chunk_bytes(
            &orig,
            CDC_MIN_SIZE as usize,
            CDC_AVG_SIZE as usize,
            CDC_MAX_SIZE as usize,
        );
        let c2 = chunk_bytes(
            &shifted,
            CDC_MIN_SIZE as usize,
            CDC_AVG_SIZE as usize,
            CDC_MAX_SIZE as usize,
        );
        let s1: HashSet<Hash> = c1.iter().map(|c| c.hash).collect();
        let reused = c2.iter().filter(|c| s1.contains(&c.hash)).count();
        assert!(
            reused * 100 >= c1.len() * 70,
            "expected >=70% chunk reuse after shift, got {reused}/{}",
            c1.len()
        );
    }
}
