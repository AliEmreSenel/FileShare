//! Transfer-protocol messages exchanged over a [`crate::crypto::SecureChannel`].
//!
//! Encoding is postcard (compact, schema-driven). Every message is decoded
//! with a hard size cap and any decode failure is a protocol error that tears
//! down the *session*, never the *transfer*: the transfer resumes on the
//! next session.

use crate::{
    engine::change::MAX_PACKED,
    manifest::{shown_text, Hash, SignedManifest, TransferId, MAX_CHUNK_SIZE, MAX_MANIFEST_BYTES},
    Error, Result,
};
use serde::{Deserialize, Serialize};

/// Largest encoded message accepted (a chunk of [`crate::MAX_CHUNK_SIZE`] plus headroom).
pub const MAX_MESSAGE: usize = 2 * 1024 * 1024;
/// Most hashes per `Hashes` message.
pub const MAX_HASHES_PER_MSG: u32 = 16 * 1024;
/// Most chunk ranges per `Request` or `Have`.
pub const MAX_RANGES: usize = 1024;
/// Longest text, such as why something failed. Longer ones are cut short.
pub const MAX_TEXT: usize = 4096;
/// Longest name of a device.
pub const MAX_NAME: usize = 128;

/// The longest message between two transports.
const MAX_SIGNAL: usize = 64 * 1024;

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
    /// It can't save the files right now (disk full, folder not writable ...),
    /// or can't read them if it's the one that sends them.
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
    /// What a transport says to the same one of the other device, to agree on
    /// a better connection than this (JSON). Sent only to peers whose Hello
    /// lists "signals".
    Signal {
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Sender: this file can't be read right now, and may be later. The
    /// receiver gets all others first. Receiver: it has all others. Or, once
    /// the sender waits for those: this is another one, and wanted. Sent only to
    /// peers whose Hello lists "later".
    Later {
        id: TransferId,
        file: u32,
    },
    /// Small chunks of a transfer, one after the other in `data`, which `zstd`
    /// made smaller or not. Sent only to peers whose Hello lists "cuts".
    Several {
        id: TransferId,
        chunks: Vec<OneOf>,
        zstd: bool,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// About passing on what several are sent (see `Share`). Between those `id`
    /// is the one they have in common, also in `Request`, `Several`,
    /// `GetChunkMap`, `ChunkMap` and `FileFailed`. Sent only to peers whose Hello
    /// lists "shares".
    Shares {
        id: TransferId,
        what: Sharing,
    },
}

/// Where there are ranges, they're of the chunks of all files one after the
/// other, each with as many as a file of its size can have at most. After its
/// last chunk comes the first of the next file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sharing {
    /// The sender: of so many who take part, you're this one, counted from 0.
    /// Each gets another piece of everything first. If it's 0 of 0, nobody needs
    /// anything of you any more. `near`: those of them to connect to.
    Turn {
        nth: u32,
        of: u32,
        near: Vec<crate::PeerId>,
    },
    /// To each other: say what you have, now and as more comes. `new`: I wasn't
    /// here before, so if you've asked me that, I didn't hear it. This one's
    /// `id` only shows that I know the common one.
    Here { new: bool },
    /// These are here. You can ask me for them.
    Has { ranges: Vec<ChunkRange> },
    /// These I've just asked someone for. Soon you can have them of me.
    Asked { ranges: Vec<ChunkRange> },
    /// Nothing more comes from me.
    Gone,
}

/// Which chunk, and how long it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneOf {
    pub file: u32,
    pub index: u64,
    pub len: u32,
}

impl Msg {
    /// What the other end takes, whatever is in the texts. Of the rest, only
    /// what's in `check_bounds` is refused, and nothing makes such messages.
    pub fn encode(mut self) -> Result<Vec<u8>> {
        self.fit_text();
        self.check_bounds()?;
        let v = postcard::to_stdvec(&self)?;
        if v.len() > MAX_MESSAGE {
            return Err(Error::protocol("message too large to send"));
        }
        Ok(v)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MESSAGE {
            return Err(Error::malformed("message too large"));
        }
        let mut m: Msg = postcard::from_bytes(bytes)?;
        m.fit_text();
        m.check_bounds()?;
        Ok(m)
    }

    /// Texts are for people to read. One that's too long or can't be shown as
    /// it is shouldn't cost the session, which would come back and hear the
    /// same again.
    fn fit_text(&mut self) {
        if let Some((text, max)) = self.text() {
            text.truncate(text.floor_char_boundary(max));
            *text = shown_text(text);
        }
    }

    /// The text in it, and how long it can be.
    fn text(&mut self) -> Option<(&mut String, usize)> {
        Some(match self {
            Msg::Profile { name: Some(name) } => (name, MAX_NAME),
            Msg::Error { message: text, .. }
            | Msg::FileFailed { reason: text, .. }
            | Msg::Control {
                control: Control::Cancel { reason: text },
                ..
            }
            | Msg::OfferReply {
                reply: OfferReply::Reject { reason: text },
                ..
            } => (text, MAX_TEXT),
            _ => return None,
        })
    }

    fn check_bounds(&self) -> Result<()> {
        let fits = match self {
            Msg::Hello {
                agent, features, ..
            } => {
                agent.len() <= 256
                    && features.len() <= 64
                    && features.iter().all(|f| f.len() <= 1024)
            }
            Msg::Offer { manifest } => manifest.bytes.len() <= MAX_MANIFEST_BYTES,
            Msg::Hashes { hashes, .. } => hashes.len() <= MAX_HASHES_PER_MSG as usize,
            Msg::GetHashes { count, .. } | Msg::GetChunkMap { count, .. } => {
                *count <= MAX_HASHES_PER_MSG
            }
            Msg::ChunkMap { chunks, .. } => {
                chunks.len() <= MAX_HASHES_PER_MSG as usize
                    && chunks
                        .iter()
                        .all(|&(len, _)| (1..=MAX_CHUNK_SIZE).contains(&len))
            }
            Msg::Request { ranges, .. }
            | Msg::Have { ranges, .. }
            | Msg::Shares {
                what: Sharing::Has { ranges } | Sharing::Asked { ranges },
                ..
            } => ranges.len() <= MAX_RANGES,
            Msg::Chunk { data, .. } | Msg::ChunkZ { data, .. } => {
                data.len() <= MAX_CHUNK_SIZE as usize
            }
            Msg::Packed { data, by, .. } => {
                data.len() <= MAX_PACKED && (1..=32).contains(&by.len())
            }
            Msg::Several { chunks, data, .. } => {
                let most = MAX_CHUNK_SIZE as u64;
                let all: u64 = chunks.iter().map(|c| c.len as u64).sum();
                data.len() as u64 <= most && all <= most && chunks.len() <= MAX_RANGES
            }
            Msg::Signal { data } => data.len() <= MAX_SIGNAL,
            _ => true,
        };
        match fits {
            true => Ok(()),
            false => Err(Error::malformed("message out of bounds")),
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
        assert_eq!(Msg::decode(&m.clone().encode().unwrap()).unwrap(), m);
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

    /// Whatever has a limit, right at it and just beyond.
    fn at_the_limits() -> Vec<(bool, Msg)> {
        let (id, file, index, start) = (TransferId([7; 16]), 3, 99, 5);
        let mut out = Vec::new();
        for over in [0, 1] {
            let mut add = |m: Msg| out.push((over == 0, m));
            let hello = |agent: usize, features: usize, each: usize| Msg::Hello {
                version: 1,
                agent: "x".repeat(agent),
                features: vec!["x".repeat(each); features],
            };
            add(hello(256 + over, 1, 1));
            add(hello(1, 64 + over, 1));
            add(hello(1, 1, 1024 + over));
            let bytes = vec![7; MAX_MANIFEST_BYTES + over];
            let sig = vec![7; 64];
            add(Msg::Offer {
                manifest: SignedManifest { bytes, sig },
            });
            let most = MAX_HASHES_PER_MSG as usize + over;
            let count = most as u32;
            add(Msg::GetHashes {
                id,
                file,
                start,
                count,
            });
            add(Msg::GetChunkMap {
                id,
                file,
                start,
                count,
            });
            let hashes = vec![[7; 32]; most];
            add(Msg::Hashes {
                id,
                file,
                start,
                hashes,
            });
            for (n, len) in [
                (most, MAX_CHUNK_SIZE),
                (1, MAX_CHUNK_SIZE + over as u32),
                (1, 1 - over as u32),
            ] {
                let chunks = vec![(len, [7; 32]); n];
                add(Msg::ChunkMap {
                    id,
                    file,
                    start,
                    chunks,
                });
            }
            let ranges = vec![
                ChunkRange {
                    start: u64::MAX,
                    count: u32::MAX
                };
                MAX_RANGES + over
            ];
            add(Msg::Request {
                id,
                file,
                ranges: ranges.clone(),
            });
            add(Msg::Have { id, file, ranges });
            let data = vec![7; MAX_CHUNK_SIZE as usize + over];
            add(Msg::Chunk {
                id,
                file,
                index,
                data: data.clone(),
            });
            add(Msg::ChunkZ {
                id,
                file,
                index,
                data,
            });
            let by = vec!["a".to_string(); 32 + over];
            add(Msg::Packed {
                id,
                file,
                index,
                by: by.clone(),
                data: vec![7; MAX_PACKED],
            });
            add(Msg::Packed {
                id,
                file,
                index,
                by: by[over..1].to_vec(),
                data: vec![7; MAX_PACKED],
            });
            add(Msg::Packed {
                id,
                file,
                index,
                by: vec!["a".into()],
                data: vec![7; MAX_PACKED + over],
            });
            let len = MAX_CHUNK_SIZE / MAX_RANGES as u32;
            for (chunks, len, more) in [
                (MAX_RANGES + over, 1, 0),
                (MAX_RANGES, len, over),
                (MAX_RANGES, len + over as u32, 0),
            ] {
                add(Msg::Several {
                    id,
                    chunks: vec![OneOf { file, index, len }; chunks],
                    zstd: false,
                    data: vec![7; MAX_CHUNK_SIZE as usize + more],
                });
            }
            // Texts always arrive, if not all of it.
            for text in ["x", "\u{e9}", "\u{1f980}", "\u{202e}", "\u{1b}[31m\n"] {
                let text = text.repeat(5000);
                let reason = text.clone();
                out.push((
                    true,
                    Msg::Profile {
                        name: Some(text.clone()),
                    },
                ));
                out.push((
                    true,
                    Msg::FileFailed {
                        id,
                        file,
                        reason: reason.clone(),
                    },
                ));
                let code = ErrorCode::Internal;
                out.push((
                    true,
                    Msg::Error {
                        id: None,
                        code,
                        message: text,
                    },
                ));
                let control = Control::Cancel {
                    reason: reason.clone(),
                };
                out.push((true, Msg::Control { id, control }));
                let reply = OfferReply::Reject { reason };
                out.push((true, Msg::OfferReply { id, reply }));
            }
        }
        // The most files that fit into an offer.
        let files = (0..MAX_MANIFEST_BYTES as u32 / 36).collect();
        let reply = OfferReply::Accept { files };
        out.push((true, Msg::OfferReply { id, reply }));
        out
    }

    /// What one device can say, the other takes as it was meant: nothing ends
    /// a session by its length. And what it wouldn't take can't be said.
    #[test]
    fn both_ends_agree_on_the_limits() {
        for (fits, m) in at_the_limits() {
            let brief = format!("{m:.60?}");
            let brief = &brief[..brief.floor_char_boundary(60)];
            let raw = postcard::to_stdvec(&m).unwrap();
            assert_eq!(Msg::decode(&raw).is_ok(), fits, "{brief}");
            let said = m.clone().encode();
            assert_eq!(said.is_ok(), fits, "{brief}");
            let Ok(said) = said else { continue };
            assert!(said.len() <= MAX_MESSAGE, "{brief}");
            let mut there = Msg::decode(&said).unwrap();
            assert_eq!(there, Msg::decode(&raw).unwrap(), "{brief}");
            let Some(text) = there.text() else {
                assert_eq!(there, m, "{brief}");
                continue;
            };
            assert!(text.0.len() <= text.1, "{brief}");
            assert!(!text.0.contains(|c| c != '\n' && crate::manifest::hidden(c)));
        }
    }

    proptest! {
        // Arbitrary bytes never panic the decoder.
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = Msg::decode(&bytes);
        }
    }
}
