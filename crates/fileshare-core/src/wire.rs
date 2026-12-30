//! What two devices say to each other over a [`crate::crypto::SecureChannel`].
//!
//! Messages are postcard, and none is larger than [`MAX_MESSAGE`]. One that isn't understood ends the
//! *session*, never the *transfer*: that goes on with the next session.
//!
//! All files of a transfer, one after the other, are one long tape of bytes. What a file is made of
//! is asked for by where that is on the tape, and so are the bytes themselves. Whoever is asked for
//! something answers it, whatever the answer is, or the session ends: nobody has to guess when to ask
//! again.

use crate::{
    engine::{
        change::MAX_PACKED,
        rules::{End, Said},
    },
    manifest::{shown_text, Hash, Share, TransferId, MAX_CHUNK_SIZE},
    Error, PeerId, Result,
};
use serde::{Deserialize, Serialize};
use std::ops::Range;

/// The largest message.
pub const MAX_MESSAGE: usize = 2 * 1024 * 1024;
/// The most pieces or ranges in one.
pub const MAX_RANGES: usize = 1024;
/// The most files, and pieces they're made of, to ask about at once.
pub const MAX_FILES: u64 = 4096;
pub const MAX_CUTS: usize = 16 * 1024;
/// How much of a large file to ask about at once.
pub const MAX_WINDOW: u64 = 16 << 20;
/// Longest text, such as a note. Longer ones are cut short.
pub const MAX_TEXT: usize = 4096;
/// Longest name of a device.
pub const MAX_NAME: usize = 128;
/// A page of the list of files.
pub const MAX_PAGE: usize = 1 << 20;

/// The longest message between two transports.
const MAX_SIGNAL: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Sender,
    Receiver,
}

/// Some whole files, or a window of a large one: where both are.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Region {
    pub files: Range<u64>,
    pub bytes: Range<u64>,
}

/// Where a piece begins, and how long it is.
pub type At = (u64, u32);

/// Why a file isn't sent right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// It isn't where it was: moved, deleted, or its drive is away.
    Away,
    /// It was only there to be sent, and doesn't come back by itself.
    Gone,
    /// It can't be read.
    Unreadable,
    /// It isn't what was offered any more.
    Changed,
    /// The sender goes on without it.
    Left,
    /// It can't be saved here.
    Unsaved,
}

/// These files don't come for now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Not {
    pub files: Range<u64>,
    pub why: Why,
    /// The number of what I said last when I looked. If they know something newer by now, those may
    /// be there again.
    pub said: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Msg {
    // The first four and `Waiting` are what devices with any two versions say to each other. They
    // stay as they are and where they are for ever, but for what's added at the end of one.
    /// The first one of each side, with the oldest version it understands.
    Hello {
        version: u16,
        agent: String,
        features: Vec<String>,
        oldest: u16,
    },
    Ping {
        n: u64,
    },
    Pong {
        n: u64,
    },
    /// What the sender of this calls themselves. Only said here, so that names never appear in
    /// public.
    Profile {
        name: Option<String>,
    },
    /// What a transport says to the same one of the other device, to agree on a better connection
    /// than this (JSON).
    Signal {
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Here are files for you. With the first page of their list.
    Offer {
        id: TransferId,
        said: Said,
        note: Option<String>,
        /// Others are sent the same: who, and what it's called among them.
        share: Option<Share>,
        pages: u64,
        #[serde(with = "serde_bytes")]
        page: Vec<u8>,
    },
    /// What I say of a transfer now, and up to where I've heard you.
    Say {
        id: TransferId,
        said: Said,
        heard: u64,
    },
    /// I don't have it (any more), and how it ended if I know.
    Over {
        id: TransferId,
        how: Option<End>,
    },
    GetList {
        id: TransferId,
        page: u64,
    },
    List {
        id: TransferId,
        page: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// What are these made of?
    GetCuts {
        id: TransferId,
        of: Region,
    },
    /// The length and the hash of each piece, one after the other, but for the files that can't be
    /// had. An answer without either: not now.
    Cuts {
        id: TransferId,
        of: Region,
        cuts: Vec<(u32, Hash)>,
        not: Vec<Not>,
    },
    Get {
        id: TransferId,
        what: Vec<At>,
    },
    /// Some of what was asked for, one after the other, changed by these modules in this order.
    Pieces {
        id: TransferId,
        what: Vec<At>,
        by: Vec<String>,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// These don't come: not now, or because of the files they're in.
    Without {
        id: TransferId,
        what: Vec<At>,
        not: Vec<Not>,
    },
    /// So much is there by now, and these bytes since I last said it.
    Got {
        id: TransferId,
        files: u64,
        bytes: u64,
        new: Vec<Range<u64>>,
    },
    /// About passing on what several are sent. Between those `id` is the one they have in common,
    /// also in `Get` and what's answered. What files are made of only the sender says.
    Shares {
        id: TransferId,
        what: Sharing,
    },
    /// So many files wait here for you, as our versions are too different to send them.
    Waiting {
        files: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sharing {
    /// The sender: of so many who take part, you're this one, counted from 0. Each gets another part
    /// of everything first. If it's 0 of 0, nobody needs anything of you any more. `near`: those of
    /// them to connect to.
    Turn {
        nth: u32,
        of: u32,
        near: Vec<PeerId>,
    },
    /// To each other: say what you have, now and as more comes. `new`: I wasn't here before, so if
    /// you've asked me that, I didn't hear it. This one's `id` only shows that I know the common one.
    Here { new: bool },
    /// These bytes are here. You can ask me for them.
    Has { ranges: Vec<Range<u64>> },
    /// These I've just asked someone for. Soon you can have them of me.
    Asked { ranges: Vec<Range<u64>> },
    /// Nothing more comes from me.
    Gone,
}

fn in_order(all: &[Range<u64>]) -> bool {
    all.len() <= MAX_RANGES && all.iter().all(|r| r.start <= r.end)
}

impl Region {
    pub(crate) fn fits(&self) -> bool {
        let Self { files, bytes } = self;
        files.start < files.end
            && files.end - files.start <= MAX_FILES
            && bytes.start <= bytes.end
            && bytes.end - bytes.start <= MAX_WINDOW
    }
}

impl Msg {
    /// What the other end takes, whatever is in the texts. Of the rest, only what's in `fits` is
    /// refused, and nothing makes such messages.
    pub fn encode(mut self) -> Result<Vec<u8>> {
        self.fit_text();
        self.check()?;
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
        let mut m: Msg = match bytes.first() {
            // The first devices with version 5 didn't say what's the `oldest`.
            Some(0) => postcard::from_bytes(&[bytes, &[0]].concat())?,
            _ => postcard::from_bytes(bytes)?,
        };
        m.fit_text();
        m.check()?;
        Ok(m)
    }

    /// What another version says, if it's one of those that never change.
    pub fn decode_common(bytes: &[u8]) -> Option<Self> {
        let common = matches!(bytes.first(), Some(0..=3 | 17));
        common.then(|| Self::decode(bytes).ok())?
    }

    /// Texts are for people to read. One that's too long or can't be shown as it is shouldn't cost
    /// the session, which would come back and hear the same again.
    fn fit_text(&mut self) {
        let (text, max) = match self {
            Msg::Profile { name: Some(name) } => (name, MAX_NAME),
            Msg::Offer {
                note: Some(note), ..
            } => (note, MAX_TEXT),
            _ => return,
        };
        text.truncate(text.floor_char_boundary(max));
        *text = shown_text(text);
    }

    /// About how much memory it takes.
    pub fn size(&self) -> usize {
        64 + match self {
            Msg::Cuts { cuts, not, .. } => size_of_val(&cuts[..]) + size_of_val(&not[..]),
            Msg::Pieces { data, .. } | Msg::List { data, .. } | Msg::Signal { data } => data.len(),
            Msg::Offer { page, share, .. } => page.len() + share.as_ref().map_or(0, Share::size),
            Msg::Shares {
                what: Sharing::Has { ranges } | Sharing::Asked { ranges },
                ..
            } => size_of_val(&ranges[..]),
            _ => 0,
        }
    }

    pub(crate) fn fits(&self) -> bool {
        let sum = |what: &[At]| what.iter().map(|(_, len)| u64::from(*len)).sum::<u64>();
        let some = |what: &[At]| {
            what.len() <= MAX_RANGES && what.iter().all(|(_, len)| *len <= MAX_CHUNK_SIZE)
        };
        let sound = |not: &[Not]| not.iter().all(|n| n.files.start <= n.files.end);
        match self {
            Msg::Hello {
                agent, features, ..
            } => {
                let each = features.iter().all(|f| f.len() <= 1024);
                agent.len() <= 256 && features.len() <= 64 && each
            }
            Msg::Signal { data } => data.len() <= MAX_SIGNAL,
            Msg::Offer { page, .. } | Msg::List { data: page, .. } => page.len() <= MAX_PAGE,
            Msg::GetCuts { of, .. } => of.fits(),
            Msg::Cuts { of, cuts, not, .. } => {
                let each = |(len, _): &(u32, Hash)| (1..=MAX_CHUNK_SIZE).contains(len);
                of.fits()
                    && cuts.len() <= MAX_CUTS
                    && cuts.iter().all(each)
                    && not.len() as u64 <= MAX_FILES
                    && sound(not)
            }
            Msg::Get { what, .. } => some(what),
            Msg::Without { what, not, .. } => some(what) && sound(not),
            Msg::Pieces { what, by, data, .. } => {
                // Together they're as long as one can be.
                what.len() <= MAX_RANGES
                    && sum(what) <= MAX_CHUNK_SIZE.into()
                    && by.len() <= 32
                    && data.len()
                        <= if by.is_empty() {
                            MAX_CHUNK_SIZE as usize
                        } else {
                            MAX_PACKED
                        }
            }
            Msg::Got { new, .. } => in_order(new),
            Msg::Shares {
                what: Sharing::Has { ranges } | Sharing::Asked { ranges },
                ..
            } => in_order(ranges),
            _ => true,
        }
    }

    fn check(&self) -> Result<()> {
        match self.fits() {
            true => Ok(()),
            false => Err(Error::malformed("message out of bounds")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ID: TransferId = TransferId([7; 16]);

    /// Whatever has a limit, right at it and just beyond.
    fn at_the_limits() -> Vec<(bool, Msg)> {
        let mut out = Vec::new();
        for over in [0, 1] {
            let mut add = |m: Msg| out.push((over == 0, m));
            let hello = |agent: usize, features: usize, each: usize| Msg::Hello {
                version: 1,
                agent: "x".repeat(agent),
                features: vec!["x".repeat(each); features],
                oldest: 1,
            };
            add(hello(256 + over, 1, 1));
            add(hello(1, 64 + over, 1));
            add(hello(1, 1, 1024 + over));
            let data = vec![7; MAX_PAGE + over];
            let page = 1;
            add(Msg::List { id: ID, page, data });
            let more = over as u64;
            let region = |files: u64, bytes: u64| Region {
                files: 5..5 + files,
                bytes: 9..9 + bytes,
            };
            for of in [
                region(MAX_FILES + more, 1),
                region(1 - more, 0),
                region(1, MAX_WINDOW + more),
            ] {
                add(Msg::GetCuts { id: ID, of });
            }
            for (n, len) in [
                (MAX_CUTS + over, MAX_CHUNK_SIZE),
                (1, MAX_CHUNK_SIZE + over as u32),
                (1, 1 - over as u32),
            ] {
                add(Msg::Cuts {
                    id: ID,
                    of: region(1, 1),
                    cuts: vec![(len, [7; 32]); n],
                    not: Vec::new(),
                });
            }
            let files = 1..2 - 2 * more;
            let (why, said) = (Why::Away, 1);
            let (what, not) = (Vec::new(), vec![Not { files, why, said }]);
            add(Msg::Without { id: ID, what, not });
            let ranges = vec![u64::MAX - 1..u64::MAX; MAX_RANGES + over];
            add(Msg::Got {
                id: ID,
                files: 1,
                bytes: 2,
                new: ranges.clone(),
            });
            let what = Sharing::Has { ranges };
            add(Msg::Shares { id: ID, what });
            let what = vec![(u64::MAX, 7); MAX_RANGES + over];
            add(Msg::Get { id: ID, what });
            let len = MAX_CHUNK_SIZE / MAX_RANGES as u32;
            let whole = MAX_CHUNK_SIZE as usize;
            for (n, len, by, data) in [
                (MAX_RANGES + over, 1, 0, 1),
                (MAX_RANGES, len, 0, whole + over),
                (MAX_RANGES, len + over as u32, 0, 1),
                (1, 1, 1, MAX_PACKED + over),
                (1, 1, 32 + over, 1),
            ] {
                add(Msg::Pieces {
                    id: ID,
                    what: vec![(3, len); n],
                    by: vec!["a".into(); by],
                    data: vec![7; data],
                });
            }
        }
        out
    }

    /// What one device can say, the other takes as it was meant: nothing ends a session by its
    /// length. And what it wouldn't take can't be said.
    #[test]
    fn both_ends_agree_on_the_limits() {
        for (fits, m) in at_the_limits() {
            let brief = format!("{m:.60?}");
            let brief = &brief[..brief.floor_char_boundary(60)];
            let raw = postcard::to_stdvec(&m).unwrap();
            assert_eq!(Msg::decode(&raw).is_ok(), fits, "{brief}");
            let said = m.clone().encode();
            assert_eq!(said.is_ok(), fits, "{brief}");
            if let Ok(said) = said {
                assert!(said.len() <= MAX_MESSAGE, "{brief}");
                assert_eq!(Msg::decode(&said).unwrap(), m, "{brief}");
            }
        }
    }

    /// The longest that's ever said of each kind isn't longer than a message may be. There's no more to
    /// count: a number is never longer than the largest.
    #[test]
    fn the_longest_can_be_said() {
        const MOST: u64 = u64::MAX;
        let said = Said {
            n: MOST,
            says: crate::engine::rules::Says::Takes,
            waits: Default::default(),
            wanted: crate::engine::rules::Wanted {
                files: MOST,
                bytes: MOST,
                without: MOST,
            },
        };
        let of = Region {
            files: MOST - MAX_FILES..MOST,
            bytes: MOST - MAX_WINDOW..MOST,
        };
        let not = |n: u64| {
            let files = MOST - 1..MOST;
            let (why, said) = (Why::Unsaved, MOST);
            vec![Not { files, why, said }; n as usize]
        };
        let what = vec![(MOST, MAX_CHUNK_SIZE); MAX_RANGES];
        let ranges = vec![MOST - 1..MOST; MAX_RANGES];
        // More than fit into a group.
        let with = vec![PeerId([7; 32]); 1000];
        let all = [
            Msg::Offer {
                id: ID,
                said,
                note: Some("x".repeat(9000)),
                share: Some(Share { id: ID, with }),
                pages: MOST,
                page: vec![7; MAX_PAGE],
            },
            Msg::List {
                id: ID,
                page: MOST,
                data: vec![7; MAX_PAGE],
            },
            Msg::Cuts {
                id: ID,
                of,
                cuts: vec![(MAX_CHUNK_SIZE, [7; 32]); MAX_CUTS],
                not: not(MAX_FILES),
            },
            Msg::Get {
                id: ID,
                what: what.clone(),
            },
            Msg::Pieces {
                id: ID,
                what: vec![(MOST, MAX_CHUNK_SIZE / MAX_RANGES as u32); MAX_RANGES],
                by: vec!["x".repeat(1000); 32],
                data: vec![7; MAX_PACKED],
            },
            Msg::Without {
                id: ID,
                what,
                not: not(MAX_RANGES as u64),
            },
            Msg::Got {
                id: ID,
                files: MOST,
                bytes: MOST,
                new: ranges.clone(),
            },
            Msg::Shares {
                id: ID,
                what: Sharing::Has { ranges },
            },
        ];
        for m in all {
            let brief = format!("{m:.20?}");
            let said = m.encode().map(|said| Msg::decode(&said).is_ok());
            assert!(matches!(said, Ok(true)), "{}", &brief[..20]);
        }
    }

    /// Texts always arrive, if not all of it.
    #[test]
    fn long_texts_are_cut_short() {
        for text in ["x", "\u{e9}", "\u{1f980}", "\u{202e}", "\u{1b}[31m\n"] {
            let name = Some(text.repeat(5000));
            let said = Msg::Profile { name }.encode().unwrap();
            let Msg::Profile { name: Some(name) } = Msg::decode(&said).unwrap() else {
                panic!("something else");
            };
            assert!(name.len() <= MAX_NAME);
            assert!(!name.contains(|c| c != '\n' && crate::manifest::hidden(c)));
        }
    }

    proptest! {
        /// Whatever comes, it doesn't panic.
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = Msg::decode(&bytes);
        }
    }
}
