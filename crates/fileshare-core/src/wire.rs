//! Transfer-protocol messages exchanged over a [`crate::crypto::SecureChannel`].
//!
//! Encoding is postcard (compact, schema-driven). Every message is decoded
//! with a hard size cap and any decode failure is a protocol error that tears
//! down the *session*, never the *transfer*: the transfer resumes on the
//! next session.

use crate::{
    engine::change::MAX_PACKED,
    manifest::{Hash, SignedManifest, TransferId},
    Error, Result,
};
use serde::{Deserialize, Serialize};

/// Largest encoded message accepted (a chunk of [`crate::manifest::MAX_CHUNK_SIZE`] plus headroom).
pub const MAX_MESSAGE: usize = 2 * 1024 * 1024;
/// Most hashes per `Hashes` message.
pub const MAX_HASHES_PER_MSG: u32 = 16 * 1024;
/// Most chunk ranges per `Request`.
pub const MAX_RANGES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkRange {
    pub start: u64,
    pub count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OfferReply {
    /// Accept the listed file indices (all others are skipped).
    Accept {
        files: Vec<u32>,
    },
    Reject {
        reason: String,
    },
    /// The offer reached the receiver and awaits a human decision.
    Pending,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Control {
    Pause,
    Resume,
    Cancel {
        reason: String,
    },
    /// `Pause` with the reason, so the other side can say why. Only sent to
    /// peers that list the `pause-why` feature (older ones can't decode it).
    PauseFor {
        why: PauseWhy,
    },
}

/// Why one side holds a transfer, as shown on the other side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PauseWhy {
    /// Its user paused it.
    User,
    /// It waits for a network that isn't metered (mobile data).
    Metered,
    /// It can't save the files right now (disk full, folder not writable ...).
    CantSave,
    /// It failed there and waits for its user to retry. Only sent to peers
    /// that list the `pause-failed` feature.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Sender,
    Receiver,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    UnknownTransfer,
    NotAuthorized,
    SourceChanged,
    SourceUnavailable,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Msg {
    Hello {
        version: u16,
        agent: String,
        features: Vec<String>,
    },
    Offer {
        manifest: SignedManifest,
    },
    OfferReply {
        id: TransferId,
        reply: OfferReply,
    },
    GetHashes {
        id: TransferId,
        file: u32,
        start: u64,
        count: u32,
    },
    Hashes {
        id: TransferId,
        file: u32,
        start: u64,
        hashes: Vec<Hash>,
    },
    Request {
        id: TransferId,
        file: u32,
        ranges: Vec<ChunkRange>,
    },
    Chunk {
        id: TransferId,
        file: u32,
        index: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    Control {
        id: TransferId,
        control: Control,
    },
    /// "I still consider this transfer live." Sent for every unfinished
    /// transfer whenever a session to the peer comes up.
    Resume {
        id: TransferId,
        role: Role,
        manifest_digest: Hash,
        paused: bool,
    },
    /// Receiver has verified and finalised every accepted file.
    Done {
        id: TransferId,
    },
    Error {
        id: Option<TransferId>,
        code: ErrorCode,
        message: String,
    },
    Ping {
        n: u64,
    },
    Pong {
        n: u64,
    },
    /// Sender can no longer serve one file (deleted, changed or unreadable).
    /// The receiver stops asking for it and finishes the others.
    FileFailed {
        id: TransferId,
        file: u32,
        reason: String,
    },
    /// The sender's own display name. Sent only inside the encrypted
    /// session, so that names never appear in public discovery records.
    Profile {
        name: Option<String>,
    },
    /// A chunk compressed with zstd. Sent only to peers whose Hello lists
    /// "zstd", and only when it saves space; the receiver checks the hash of
    /// the decompressed bytes exactly as for `Chunk`.
    ChunkZ {
        id: TransferId,
        file: u32,
        index: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Receiver: these chunks are verified and stored (sent in batches to
    /// peers whose Hello lists "have"). Lets the sender show what really
    /// arrived, not just what it sent.
    Have {
        id: TransferId,
        file: u32,
        ranges: Vec<ChunkRange>,
    },
    /// Receiver (CDC v3): ask for `(len, hash)` chunk descriptors for a file.
    GetChunkMap {
        id: TransferId,
        file: u32,
        start: u64,
        count: u32,
    },
    /// Sender (CDC v3): reply with `(len, hash)` chunk descriptors.
    ChunkMap {
        id: TransferId,
        file: u32,
        start: u64,
        chunks: Vec<(u32, Hash)>,
    },
    /// A chunk that modules changed, in the order of `by`. Sent only to peers
    /// whose Hello lists each as `pack:<name>=...`. The receiver has the same
    /// modules undo it, and checks the hash of what comes out as for `Chunk`.
    Packed {
        id: TransferId,
        file: u32,
        index: u64,
        by: Vec<String>,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
}

impl Msg {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let v = postcard::to_stdvec(self)?;
        if v.len() > MAX_MESSAGE {
            return Err(Error::protocol("message too large to send"));
        }
        Ok(v)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::malformed("message too large"));
        }
        let m: Msg = postcard::from_bytes(bytes)?;
        m.check_bounds()?;
        Ok(m)
    }

    fn check_bounds(&self) -> Result<()> {
        match self {
            Msg::Hello {
                agent, features, ..
            } if agent.len() > 256 || features.len() > 64 => {
                Err(Error::malformed("hello too large"))
            }
            Msg::Hashes { hashes, .. } if hashes.len() > MAX_HASHES_PER_MSG as usize => {
                Err(Error::malformed("too many hashes"))
            }
            Msg::GetHashes { count, .. } | Msg::GetChunkMap { count, .. }
                if *count > MAX_HASHES_PER_MSG =>
            {
                Err(Error::malformed("too many hashes requested"))
            }
            Msg::ChunkMap { chunks, .. }
                if chunks.len() > MAX_HASHES_PER_MSG as usize
                    || chunks
                        .iter()
                        .any(|&(len, _)| len == 0 || len > crate::manifest::MAX_CHUNK_SIZE) =>
            {
                Err(Error::malformed("invalid chunk map entry"))
            }
            Msg::Request { ranges, .. } | Msg::Have { ranges, .. } if ranges.len() > MAX_RANGES => {
                Err(Error::malformed("too many ranges"))
            }
            Msg::Profile { name: Some(name) } if name.len() > 128 => {
                Err(Error::malformed("name too long"))
            }
            Msg::Chunk { data, .. } | Msg::ChunkZ { data, .. }
                if data.len() > crate::manifest::MAX_CHUNK_SIZE as usize =>
            {
                Err(Error::malformed("chunk too large"))
            }
            Msg::Packed { data, by, .. }
                if data.len() > MAX_PACKED || by.is_empty() || by.len() > 32 =>
            {
                Err(Error::malformed("changed chunk too large"))
            }
            Msg::Error { message, .. }
            | Msg::Control {
                control: Control::Cancel { reason: message },
                ..
            }
            | Msg::FileFailed {
                reason: message, ..
            } if message.len() > 4096 => Err(Error::malformed("text too long")),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn roundtrip() {
        let m = Msg::Chunk {
            id: TransferId([7; 16]),
            file: 3,
            index: 99,
            data: vec![1, 2, 3],
        };
        assert_eq!(Msg::decode(&m.encode().unwrap()).unwrap(), m);
    }

    // Older peers know only the first three Control variants: those must
    // keep their encoding, and the reasoned pause must come after them.
    #[test]
    fn control_variants_keep_their_wire_numbers() {
        let enc = |c: Control| postcard::to_stdvec(&c).unwrap();
        assert_eq!(enc(Control::Pause), [0]);
        assert_eq!(enc(Control::Resume), [1]);
        assert_eq!(
            enc(Control::Cancel {
                reason: String::new()
            })[0],
            2
        );
        assert_eq!(
            enc(Control::PauseFor {
                why: PauseWhy::User
            }),
            [3, 0]
        );
        assert_eq!(
            enc(Control::PauseFor {
                why: PauseWhy::Metered
            }),
            [3, 1]
        );
        assert_eq!(
            enc(Control::PauseFor {
                why: PauseWhy::CantSave
            }),
            [3, 2]
        );
        assert_eq!(
            enc(Control::PauseFor {
                why: PauseWhy::Failed
            }),
            [3, 3]
        );
    }

    proptest! {
        // Arbitrary bytes never panic the decoder.
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = Msg::decode(&bytes);
        }
    }
}
