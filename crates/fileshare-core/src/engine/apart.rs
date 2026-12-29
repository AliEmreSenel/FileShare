//! Devices whose version speaks another protocol. They still see each other, and hear what's wrong,
//! over a connection that no transfer knows of: those wait, and go on once both have a version that
//! understands the other. What's said on it is the same in all versions ([`Msg::decode_common`]).

use super::*;
use serde::{Deserialize, Serialize};

/// Whoever says that more waits every moment isn't told of each time.
const OFTEN: Duration = Duration::from_secs(60);

/// Their version of FileShare, next to this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Version {
    Older,
    Newer,
}

impl Version {
    /// Of a device with this version, and what's the oldest it understands. None if both understand
    /// the older one of the two.
    pub(super) fn of(version: u16, oldest: u16) -> Option<Self> {
        if version.min(PROTOCOL_VERSION) >= oldest.max(PROTOCOL_OLDEST) {
            return None;
        }
        Some(match version < PROTOCOL_VERSION {
            true => Self::Older,
            false => Self::Newer,
        })
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::Older => "an older version of FileShare: it has to be updated there",
            Self::Newer => "a newer version of FileShare: update it here",
        }
    }
}

/// One of them.
pub(super) struct Other {
    version: Version,
    on: Vec<Sess>,
    /// How many files wait there and here, as the user was told.
    theirs: u64,
    ours: u64,
    told: Option<Instant>,
    /// What was said of `ours` on this connection.
    said: u64,
    /// What a device with 0.2 has offered, which it doesn't say together.
    offered: HashMap<TransferId, u64>,
}

impl State {
    pub fn apart(&self, p: &PeerId) -> &[Sess] {
        self.others.get(p).map_or(&[], |o| &o.on)
    }

    pub fn every_session(&self) -> impl Iterator<Item = &Sess> {
        let apart = self.others.values().flat_map(|o| &o.on);
        self.sessions.values().flatten().chain(apart)
    }

    pub fn every_session_mut(&mut self) -> impl Iterator<Item = &mut Sess> {
        let apart = self.others.values_mut().flat_map(|o| &mut o.on);
        self.sessions.values_mut().flatten().chain(apart)
    }

    pub fn version_of(&self, p: &PeerId) -> Option<Version> {
        self.others.get(p).map(|o| o.version)
    }

    /// Say how many files wait here for each of them. Whose user is to be told.
    pub fn wait_apart(&mut self) -> Vec<PeerId> {
        let (transfers, mut more) = (&self.transfers, Vec::new());
        for (p, o) in self.others.iter_mut().filter(|(_, o)| !o.on.is_empty()) {
            let ours = transfers.going().filter(|t| t.rec.peer == *p);
            let ours = ours.filter(|t| t.sends() && t.is_open());
            let files = ours.map(|t| t.rec.files).sum();
            if files > std::mem::replace(&mut o.ours, files) {
                more.push(*p);
            }
            if files != std::mem::replace(&mut o.said, files) {
                o.on.iter().for_each(|s| s.ctl.send(Msg::Waiting { files }));
            }
        }
        more
    }
}

impl Node {
    /// Those whose version is too different.
    pub fn versions(&self) -> HashMap<PeerId, Version> {
        let st = self.inner.st.lock().unwrap();
        st.others.iter().map(|(p, o)| (*p, o.version)).collect()
    }

    /// The first word of someone with such a version.
    pub(super) fn comes_apart(&self, ctx: &SessCtx, version: Version) -> Result<()> {
        let ends = || Error::Unsupported(format!("they have {}", version.text()));
        let mut st = self.inner.st.lock().unwrap();
        // It can be said again, when what they can do changes.
        let on = st.sessions(&ctx.peer).iter().find(|s| s.id == ctx.sid);
        let Some(on) = on.cloned() else {
            return Ok(());
        };
        // A stranger has heard this one's by now.
        if !st.familiar().contains(&ctx.peer) {
            return Err(ends());
        }
        let other = st.others.entry(ctx.peer).or_insert_with(|| Other {
            version,
            on: Vec::new(),
            theirs: 0,
            ours: 0,
            told: None,
            said: 0,
            offered: HashMap::new(),
        });
        (other.version, other.said) = (version, 0);
        // That would only drain batteries.
        if Kind::of(&on.info) == Kind::Nearby {
            return Err(ends());
        }
        other.on.push(on);
        // Both may have called at the same time.
        if other.on.len() > 2 {
            let _ = other.on.remove(0).close.send(true);
        }
        drop(st);
        ctx.feats.apart.store(true, Ordering::Relaxed);
        self.on_session_down(ctx.peer, ctx.sid, ends().to_string(), false);
        self.emit_person(ctx.peer);
        Ok(())
    }

    /// A connection with one of them is over.
    pub(super) fn apart_is_down(&self, peer: PeerId, sid: u64, reason: String) {
        let mut st = self.inner.st.lock().unwrap();
        let Some(other) = st.others.get_mut(&peer) else {
            return;
        };
        let was = other.on.iter().position(|s| s.id == sid);
        let lasted = was.is_some_and(|i| other.on.remove(i).since.elapsed() >= LASTS);
        if lasted {
            st.backoff.remove(&peer);
        }
        drop(st);
        self.inner.wake.notify_one();
        self.emit(Event::SessionDown { peer, reason });
    }

    fn who(&self, peer: &PeerId) -> String {
        (self.shown_name(peer)).unwrap_or_else(|| peer.fingerprint())
    }

    /// So many files wait there for this device.
    pub(super) fn waits_there(&self, peer: PeerId, files: u64) {
        let version = {
            let mut st = self.inner.st.lock().unwrap();
            let Some(o) = st.others.get_mut(&peer) else {
                return;
            };
            let more = files > std::mem::replace(&mut o.theirs, files);
            if !more || o.told.is_some_and(|at| at.elapsed() < OFTEN) {
                return;
            }
            o.told = Some(Instant::now());
            o.version
        };
        let (who, what) = (self.who(&peer), some_files(files));
        let text = version.text();
        self.warn(
            peer,
            format!("{who} wants to send you {what}, but has {text}."),
        );
    }

    pub(super) fn tell_apart(&self, waits: Vec<PeerId>) {
        for peer in waits {
            let Some(version) = self.inner.st.lock().unwrap().version_of(&peer) else {
                continue;
            };
            let (who, text) = (self.who(&peer), version.text());
            self.warn(
                peer,
                format!("Your files for {who} wait. They have {text}."),
            );
        }
    }

    /// A device with version 0.2 called, which doesn't know whom to call: this one doesn't say who
    /// it is to such. If it's someone known, they're called instead.
    pub(super) fn old_called(&self) {
        let mut st = self.inner.st.lock().unwrap();
        let now = Instant::now();
        if (st.called_old).is_some_and(|at| now.duration_since(at) < old::AGAIN) {
            return;
        }
        st.called_old = Some(now);
        for p in st.familiar() {
            if st.peers.get(&p).is_none_or(|e| !e.blocked) {
                self.dial_if_due(&mut st, p);
            }
        }
    }

    /// What a device with version 0.2 says, as this version would.
    pub(super) fn old_says(&self, ctx: &SessCtx, bytes: &[u8]) -> Option<Msg> {
        let (id, files) = match old::decode(bytes)? {
            old::Heard::Msg(m) => return Some(m),
            old::Heard::Offer(id, files) => (id, files),
        };
        ctx.ctl.reply(Msg::Over { id, how: None });
        let mut st = self.inner.st.lock().unwrap();
        let offered = &mut st.others.get_mut(&ctx.peer)?.offered;
        if offered.len() < MAX_OVER {
            offered.insert(id, files);
        }
        let files = offered.values().sum();
        Some(Msg::Waiting { files })
    }
}

fn some_files(files: u64) -> String {
    match files {
        1 => "a file".into(),
        n => format!("{n} files"),
    }
}

/// Version 0.2, which hangs up on any other. So it's told that this is one, and a word of why
/// nothing comes of what it offers: it shows that, and keeps the transfer.
pub(super) mod old {
    use super::*;
    use crate::store::old::Signed;

    pub const SUITE: &str = crypto::noise::SUITE_OLDER;
    /// Not more often than this for those that call.
    pub const AGAIN: Duration = Duration::from_secs(10);
    const VERSION: u16 = 2;

    /// What isn't looked at here has nothing in it.
    #[derive(Serialize, Deserialize)]
    enum Old {
        Hello {
            version: u16,
            agent: String,
            features: Vec<String>,
        },
        #[serde(skip_serializing)]
        Offer(Signed),
        OfferReply,
        GetHashes,
        Hashes,
        Request,
        Chunk,
        Control,
        Resume,
        Done,
        Error {
            id: Option<TransferId>,
            code: Code,
            message: String,
        },
        Ping {
            n: u64,
        },
        Pong {
            n: u64,
        },
        FileFailed,
        Profile {
            name: Option<String>,
        },
    }

    #[derive(Serialize, Deserialize)]
    enum Code {
        UnknownTransfer,
        NotAuthorized,
        SourceChanged,
        SourceUnavailable,
        Internal,
    }

    pub enum Heard {
        Msg(Msg),
        Offer(TransferId, u64),
    }

    /// None if it doesn't know such a thing.
    pub fn encode(m: Msg) -> Option<Vec<u8>> {
        let old = match m {
            Msg::Hello { agent, .. } => Old::Hello {
                version: VERSION,
                agent,
                features: vec!["profile".into()],
            },
            Msg::Ping { n } => Old::Ping { n },
            Msg::Pong { n } => Old::Pong { n },
            Msg::Profile { name } => Old::Profile { name },
            Msg::Over { id, .. } => Old::Error {
                id: Some(id),
                code: Code::Internal,
                message: "it has a newer version of FileShare. Update yours to send files to it."
                    .into(),
            },
            _ => return None,
        };
        postcard::to_stdvec(&old).ok()
    }

    pub fn decode(bytes: &[u8]) -> Option<Heard> {
        let bytes = Some(bytes).filter(|b| b.len() <= crate::wire::MAX_MESSAGE)?;
        Some(Heard::Msg(match postcard::from_bytes(bytes).ok()? {
            Old::Hello { version, agent, .. } => Msg::Hello {
                version,
                agent,
                features: Vec::new(),
                oldest: version,
            },
            Old::Ping { n } => Msg::Ping { n },
            Old::Pong { n } => Msg::Pong { n },
            Old::Profile { name } => Msg::Profile { name },
            Old::Offer(of) => {
                let (id, files) = of.about()?;
                return Some(Heard::Offer(id, files));
            }
            _ => return None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_versions_understand_each_other_if_the_newer_one_knows_the_older() {
        let (now, oldest) = (PROTOCOL_VERSION, PROTOCOL_OLDEST);
        assert_eq!(Version::of(now, oldest), None);
        assert_eq!(Version::of(now + 3, now), None);
        assert_eq!(Version::of(now + 3, now + 1), Some(Version::Newer));
        assert_eq!(Version::of(oldest - 1, 0), Some(Version::Older));
        assert_eq!(Version::of(2, 2), Some(Version::Older));
        // Whoever says that isn't right, and nothing is assumed of them.
        assert_eq!(Version::of(now, now + 1), Some(Version::Newer));
    }

    /// Whatever else changes: this is what any two versions say to each other.
    #[test]
    fn what_all_versions_say_never_changes() {
        let (hello, name) = (
            Msg::Hello {
                version: 300,
                agent: "ab".into(),
                features: vec!["c".into()],
                oldest: 5,
            },
            Msg::Profile {
                name: Some("Ann".into()),
            },
        );
        let all: [(Msg, &[u8]); 5] = [
            (hello, b"\x00\xac\x02\x02ab\x01\x01c\x05"),
            (Msg::Ping { n: 7 }, b"\x01\x07"),
            (Msg::Pong { n: 7 }, b"\x02\x07"),
            (name, b"\x03\x01\x03Ann"),
            (Msg::Waiting { files: 9 }, b"\x11\x09"),
        ];
        for (m, bytes) in all {
            assert_eq!(m.clone().encode().unwrap(), bytes);
            assert_eq!(Msg::decode_common(bytes).as_ref(), Some(&m));
            // A later one may say more.
            let more = [bytes, b"more"].concat();
            assert_eq!(Msg::decode_common(&more), Some(m));
        }
        // The first ones with version 5 end there, and all works with them.
        match Msg::decode_common(b"\x00\x05\x02ab\x00") {
            Some(Msg::Hello {
                version, oldest, ..
            }) => assert_eq!(Version::of(version, oldest), None),
            other => panic!("{other:?}"),
        }
        let id = TransferId([7; 16]);
        let ours = Msg::Over { id, how: None }.encode().unwrap();
        assert_eq!(Msg::decode_common(&ours), None);
        assert_eq!(Msg::decode_common(b""), None);
    }

    /// As version 0.2 wrote it, and nothing else ends the connection.
    #[test]
    fn version_0_2_hears_why_it_has_to_wait() {
        let says = |m: Msg| old::encode(m).unwrap();
        assert_eq!(says(Msg::Ping { n: 7 }), b"\x0b\x07");
        assert_eq!(says(Msg::Pong { n: 7 }), b"\x0c\x07");
        assert_eq!(says(Msg::Profile { name: None }), b"\x0e\x00");
        let id = TransferId([7; 16]);
        let why = says(Msg::Over { id, how: None });
        assert_eq!(why[..19], [&[10, 1][..], &id.0, &[4]].concat());
        assert!(why.ends_with(b"to send files to it."));
        assert!(old::encode(Msg::Waiting { files: 1 }).is_none());

        let heard = |b: &[u8]| match old::decode(b) {
            Some(old::Heard::Msg(m)) => Some(m),
            _ => None,
        };
        assert_eq!(heard(b"\x0b\x07"), Some(Msg::Ping { n: 7 }));
        let hello = heard(b"\x00\x02\x01a\x01\x07profile");
        assert!(matches!(hello, Some(Msg::Hello { version: 2, .. })));
        // Of the files, one after the other: path, size, root, and three that aren't there.
        let file = [b"\x01a\x05".as_slice(), &[9; 32], &[0; 3]].concat();
        let list = [
            &[1][..],
            &id.0,
            &[8; 32],
            &[0, 1, 64, 2],
            &file,
            &file,
            &[0],
        ]
        .concat();
        let offer = [&[1][..], &postcard::to_stdvec(&list).unwrap(), &[0]].concat();
        let offer = old::decode(&offer);
        assert!(matches!(offer, Some(old::Heard::Offer(of, 2)) if of == id));
        for other in 0..=255 {
            let _ = old::decode(&[other]);
            let _ = old::decode(&[1, 1, other]);
        }
    }
}
