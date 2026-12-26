//! What's in the box that a mailbox keeps for someone: a whole small transfer.

use super::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct Payload {
    manifest: SignedManifest,
    files: Vec<serde_bytes::ByteBuf>,
    // For version 4 of a manifest the lengths of each file's chunks follow. For
    // the others, whoever opens it finds out how they were cut.
}

/// A file, and what it's cut into.
type Cut = (serde_bytes::ByteBuf, Chunks);

pub(super) fn pack(signed: SignedManifest, version: u16, files: Vec<Cut>) -> Result<Vec<u8>> {
    let lens = |c: &Cut| c.1.list().iter().map(|c| c.0).collect::<Vec<_>>();
    let lens: Vec<_> = files.iter().map(lens).collect();
    let files = files.into_iter().map(|c| c.0).collect();
    let mut all = postcard::to_stdvec(&Payload {
        manifest: signed,
        files,
    })?;
    if version == PROTOCOL_VERSION_CUTS {
        all.extend(postcard::to_stdvec(&lens)?);
    }
    Ok(all)
}

/// Only if all of it is what the sender says it is.
pub(super) fn unpack(payload: &[u8]) -> Result<(SignedManifest, Manifest, Vec<Cut>)> {
    let (p, rest) = postcard::take_from_bytes::<Payload>(payload)?;
    let m = p.manifest.verify()?;
    let count = m.files.len();
    let lens: Vec<Vec<u32>> = match m.version {
        PROTOCOL_VERSION_CUTS => postcard::from_bytes(rest)?,
        PROTOCOL_VERSION_CDC => {
            let cut = |data: &serde_bytes::ByteBuf| How::Old.cut(data.len() as u64).bytes(data);
            let lens = |c: Chunks| c.list().iter().map(|c| c.0).collect();
            p.files.iter().map(cut).map(lens).collect()
        }
        _ => {
            let lens = |data: &serde_bytes::ByteBuf| {
                let all = data.chunks(m.chunk_size as usize);
                all.map(|c| c.len() as u32).collect()
            };
            p.files.iter().map(lens).collect()
        }
    };
    if p.files.len() != count || lens.len() != count {
        return Err(Error::malformed("sealed transfer file count mismatch"));
    }
    let mut files = Vec::with_capacity(count);
    for (f, (data, lens)) in p.files.into_iter().zip(lens).enumerate() {
        let size = m.files[f].size;
        let fits = cdc::fits(m.version, size, 0, lens.iter().copied()) == Some(size);
        let chunks = fits.then(|| Chunks::of(&data, lens)).flatten();
        let chunks = chunks.filter(|c| m.is_list_of(f, c));
        let wrong = || Error::Integrity(format!("sealed file {f} does not match its manifest"));
        files.push((data, chunks.ok_or_else(wrong)?));
    }
    Ok((p.manifest, m, files))
}
