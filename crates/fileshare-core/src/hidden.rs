//! What a device says about itself where anyone can listen, so that only those
//! who know its ID can tell who it is and what it says.
//!
//! In public networks something has to be looked up under a name. There a
//! device goes by another one each week ([`Hidden`]): its key times a number
//! that follows from its ID and the week, as Tor's onion services do it. That
//! is a key too, so the device can sign what's kept under it, as those
//! networks demand. What's kept is encrypted, with a key that follows from the
//! ID and the week as well. Without the ID there's no telling whose name it is,
//! or that last week's was the same device's.
//!
//! Nearby everyone hears everything, so there no name is needed: a device
//! encrypts what it says ([`Said`]), and those who know it ([`Circle`]) try
//! whether they can read it. That works whatever its clock says.

use crate::{
    discovery::{PeerRecord, SignedPeerRecord, CLOCK_SLACK_SECS},
    Error, Identity, PeerId, Result,
};
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
use curve25519_dalek::{edwards::CompressedEdwardsY, Scalar};
use ed25519_dalek::{
    hazmat::{raw_sign, ExpandedSecretKey},
    Sha512, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

const WEEK_SECS: u64 = 7 * 24 * 3600;
const NONCE_BYTES: usize = 12;
/// How much longer something is once it's encrypted.
pub const SEALED_BYTES: usize = NONCE_BYTES + 16;
/// How long someone who isn't known is still recognised after we looked for them.
const SOUGHT_FOR: Duration = Duration::from_secs(600);

type Key = [u8; 32];

fn seal(key: &Key, what: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|e| Error::Other(e.to_string()))?;
    let sealed = ChaCha20Poly1305::new(key.into()).encrypt(&Nonce::from(nonce), what);
    let sealed = sealed.map_err(|_| Error::malformed("too long to encrypt"))?;
    Ok([&nonce[..], &sealed].concat())
}

fn open(key: &Key, sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, sealed) = sealed.split_first_chunk::<NONCE_BYTES>()?;
    let cipher = ChaCha20Poly1305::new(key.into());
    cipher.decrypt(&Nonce::from(*nonce), sealed).ok()
}

/// How a device is found in public networks for a week, by those who know it.
#[derive(Clone)]
pub struct Hidden {
    /// What it goes by. Whoever has the key to it is that device.
    pub name: PeerId,
    key: Key,
    factor: Scalar,
}

/// The weeks it may be for others: clocks can be wrong. A device that wants to
/// be found is there under each one's name; who looks for it tries only theirs.
pub fn weeks(now: u64) -> impl Iterator<Item = u64> {
    let first = now.saturating_sub(CLOCK_SLACK_SECS) / WEEK_SECS;
    first..=now.saturating_add(CLOCK_SLACK_SECS) / WEEK_SECS
}

impl Hidden {
    /// How to find `peer` at `now`.
    pub fn at(peer: &PeerId, now: u64) -> Result<Self> {
        Self::of(peer, now / WEEK_SECS)
    }

    fn of(peer: &PeerId, week: u64) -> Result<Self> {
        let about = [&peer.0[..], &week.to_le_bytes()].concat();
        let mut factor = [0; 64];
        let mut hash = blake3::Hasher::new_derive_key("fileshare v5 hidden name");
        hash.update(&about).finalize_xof().fill(&mut factor);
        let factor = Scalar::from_bytes_mod_order_wide(&factor);
        let id = CompressedEdwardsY(peer.0).decompress();
        let id = id.ok_or_else(|| Error::malformed("not a device's ID"))?;
        Ok(Self {
            name: PeerId((id * factor).compress().0),
            key: blake3::derive_key("fileshare v5 hidden content", &about),
            factor,
        })
    }

    pub fn seal(&self, what: &[u8]) -> Result<Vec<u8>> {
        seal(&self.key, what)
    }

    pub fn open(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        open(&self.key, sealed)
    }
}

/// This device under its name for a week.
pub struct Disguise {
    pub hidden: Hidden,
    key: ExpandedSecretKey,
    /// For what else has to follow from it, and nobody else may know.
    pub secret: [u8; 32],
}

impl Disguise {
    pub fn new(me: &Identity, week: u64) -> Result<Self> {
        let hidden = Hidden::of(&me.peer_id(), week)?;
        let mut key = ExpandedSecretKey::from(&me.seed());
        key.scalar *= hidden.factor;
        // Another for each: one that signs with two keys gives both away.
        let mut about = key.hash_prefix.to_vec();
        about.extend_from_slice(&hidden.name.0);
        key.hash_prefix = blake3::derive_key("fileshare v5 hidden signer", &about);
        let secret = blake3::derive_key("fileshare v5 hidden secret", &about);
        Ok(Self {
            hidden,
            key,
            secret,
        })
    }

    /// Signed with the key that [`Hidden::name`] is.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; 64]> {
        let name = VerifyingKey::from_bytes(&self.hidden.name.0);
        let name = name.map_err(|_| Error::Auth("invalid public key".into()))?;
        Ok(raw_sign::<Sha512>(&self.key, message, &name).to_bytes())
    }
}

/// What a device says about itself to those nearby.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Said {
    /// To everyone.
    Open(SignedPeerRecord),
    /// To those who know its ID: only they can read it, or tell who said it.
    Sealed(#[serde(with = "serde_bytes")] Vec<u8>),
}

/// The key to what `peer` says nearby, which everyone has who knows it.
fn nearby_key(peer: &PeerId) -> Key {
    blake3::derive_key("fileshare v5 nearby", &peer.0)
}

/// A question only `peer` understands: whether it's here.
pub fn ask_for(peer: &PeerId) -> Result<Vec<u8>> {
    seal(&nearby_key(peer), b"")
}

/// Whether that asks for `me`.
pub fn asks_for(question: &[u8], me: &PeerId) -> bool {
    open(&nearby_key(me), question).is_some()
}

/// What shows that who makes this connection, which begins with `first`, knows
/// that it's to `peer`. Only then does that one say who it is: nobody learns
/// it by trying addresses.
#[cfg_attr(not(feature = "noise"), allow(dead_code))]
pub(crate) fn knock(peer: &PeerId, prologue: &[u8], first: &[u8]) -> [u8; 32] {
    let key = blake3::derive_key("fileshare v5 knock", &peer.0);
    let mut hash = blake3::Hasher::new_keyed(&key);
    hash.update(blake3::hash(prologue).as_bytes()).update(first);
    hash.finalize().into()
}

/// Whom this device recognises nearby, and whether strangers may see who it is.
#[derive(Default, Debug)]
pub struct Circle(Mutex<Inside>);

#[derive(Default, Debug)]
struct Inside {
    /// Strangers may see it: always, or until then.
    open: bool,
    until: Option<Instant>,
    known: HashMap<PeerId, Key>,
    sought: HashMap<PeerId, (Key, Instant)>,
}

impl Circle {
    pub fn is_open(&self) -> bool {
        let inside = self.0.lock().unwrap();
        inside.open || inside.until.is_some_and(|until| until > Instant::now())
    }

    /// What it was before.
    pub fn set_open(&self, open: bool) -> bool {
        std::mem::replace(&mut self.0.lock().unwrap().open, open)
    }

    /// Strangers may see it for so long, at least. `None`: no longer than
    /// [`Self::set_open`] says.
    pub fn open_for(&self, long: Option<Duration>) {
        self.0.lock().unwrap().until = long.map(|long| Instant::now() + long);
    }

    /// How long that still goes on.
    pub(crate) fn left(&self) -> Option<Duration> {
        let until = self.0.lock().unwrap().until?;
        let left = until.checked_duration_since(Instant::now())?;
        (!left.is_zero()).then_some(left)
    }

    /// Only those are known.
    pub fn know(&self, all: impl Iterator<Item = PeerId>) {
        let mut inside = self.0.lock().unwrap();
        let mut old = std::mem::take(&mut inside.known);
        let key = |p| (p, old.remove(&p).unwrap_or_else(|| nearby_key(&p)));
        inside.known = all.map(key).collect();
    }

    /// `peer` is looked for: recognise it for a while.
    pub fn seek(&self, peer: PeerId) {
        let mut inside = self.0.lock().unwrap();
        let now = Instant::now();
        inside.sought.retain(|_, (_, until)| *until > now);
        inside
            .sought
            .insert(peer, (nearby_key(&peer), now + SOUGHT_FOR));
    }

    /// How `record`, which is this device's, is said now.
    pub fn say(&self, record: &SignedPeerRecord, me: &PeerId) -> Result<Said> {
        if self.is_open() {
            return Ok(Said::Open(record.clone()));
        }
        let record = postcard::to_stdvec(record)?;
        Ok(Said::Sealed(seal(&nearby_key(me), &record)?))
    }

    /// Who said that, if they can be told. It was said just now, whatever time
    /// it was there.
    pub fn hear(&self, said: Said) -> Option<(SignedPeerRecord, PeerRecord)> {
        let (signed, by) = match said {
            Said::Open(record) => (record, None),
            Said::Sealed(sealed) => {
                let inside = self.0.lock().unwrap();
                let sought = inside.sought.iter().map(|(p, (key, _))| (p, key));
                let mut all = inside.known.iter().chain(sought);
                let (peer, record) = all.find_map(|(p, key)| Some((*p, open(key, &sealed)?)))?;
                (postcard::from_bytes(&record).ok()?, Some(peer))
            }
        };
        let record = signed.verify(0).ok()?;
        by.is_none_or(|by| by == record.peer)
            .then_some((signed, record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_knows_the_id_finds_and_reads_it_and_nobody_else() {
        let (me, other) = (Identity::generate(), Identity::generate());
        let now = 100 * WEEK_SECS + WEEK_SECS / 2;
        let mine = Disguise::new(&me, weeks(now).next().unwrap()).unwrap();
        let found = Hidden::at(&me.peer_id(), now).unwrap();
        assert_eq!(found.name, mine.hidden.name);
        // Anyone can check what's signed, as with any key.
        let signature = mine.sign(b"hello").unwrap();
        // As those who know nothing of FileShare do.
        let is = |by: &PeerId, what| {
            let key = VerifyingKey::from_bytes(&by.0).unwrap();
            key.verify_strict(what, &signature.into()).is_ok()
        };
        assert!(is(&found.name, b"hello") && !is(&found.name, b"hullo"));
        assert!(!is(&me.peer_id(), b"hello"));

        let sealed = mine.hidden.seal(b"where I am").unwrap();
        assert_eq!(sealed.len(), 10 + SEALED_BYTES);
        assert_eq!(found.open(&sealed).unwrap(), b"where I am");
        let later = Hidden::at(&me.peer_id(), now + WEEK_SECS).unwrap();
        for wrong in [later, Hidden::at(&other.peer_id(), now).unwrap()] {
            assert_ne!(wrong.name, found.name);
            assert!(wrong.open(&sealed).is_none());
        }
        assert!(found.open(b"short").is_none());
    }

    #[test]
    fn a_wrong_clock_finds_it_too() {
        let change = 100 * WEEK_SECS;
        for now in [change - 3600, change, change + 3600] {
            for looks in [now - CLOCK_SLACK_SECS, now, now + CLOCK_SLACK_SECS] {
                assert!(weeks(now).any(|week| week == looks / WEEK_SECS));
            }
        }
        assert_eq!(weeks(change + WEEK_SECS / 2).count(), 1);
    }

    #[test]
    fn strangers_hear_only_who_is_open() {
        let me = Identity::generate();
        let record = PeerRecord {
            peer: me.peer_id(),
            seq: 1,
            expires_at: 1,
            name: Some("me".into()),
            handle: None,
            addresses: Vec::new(),
        };
        let signed = record.sign(&me).unwrap();
        let (mine, theirs) = (Circle::default(), Circle::default());
        let say = || mine.say(&signed, &me.peer_id()).unwrap();
        assert!(theirs.hear(say()).is_none());
        theirs.seek(me.peer_id());
        assert_eq!(theirs.hear(say()).unwrap(), (signed.clone(), record));
        let contact = Circle::default();
        contact.know([me.peer_id()].into_iter());
        assert!(contact.hear(say()).is_some());
        contact.know(std::iter::empty());
        assert!(contact.hear(say()).is_none());

        mine.open_for(Some(Duration::from_secs(60)));
        assert_eq!(say(), Said::Open(signed.clone()));
        assert!(contact.hear(say()).is_some());
        mine.open_for(None);
        assert!(contact.hear(say()).is_none());

        let question = ask_for(&me.peer_id()).unwrap();
        assert!(asks_for(&question, &me.peer_id()));
        assert!(!asks_for(&question, &Identity::generate().peer_id()));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// In place of the hash: another name for each week.
    fn by_week(_: &PeerId, week: u64) -> Result<Hidden> {
        let mut name = [0; 32];
        name[..8].copy_from_slice(&week.to_le_bytes());
        Ok(Hidden {
            name: PeerId(name),
            key: [0; 32],
            factor: Scalar::ZERO,
        })
    }

    fn week_of(hidden: Result<Hidden>) -> u64 {
        let name = hidden.unwrap().name.0;
        u64::from_le_bytes(*name.first_chunk().unwrap())
    }

    /// If one said where it is, and another looks for it later: unless their clocks and the time
    /// since then are too far apart, the only name it tries is one of those under which that was
    /// said. So it's what was said last, and nothing that's left from before. Nor is it too old: it
    /// was good for a while when it was said.
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::stub(Hidden::of, by_week)]
    fn they_look_where_it_is() {
        let peer = PeerId([0; 32]);
        // By its own clock, and by the other's now. For thousands of weeks.
        let some_time = || kani::any_where(|t: &u64| *t < 1 << 33);
        let (said, now) = (some_time(), some_time());
        kani::assume(now.abs_diff(said) <= CLOCK_SLACK_SECS);
        let looks = week_of(Hidden::at(&peer, now));
        let mut names = weeks(said).map(|week| week_of(Hidden::of(&peer, week)));
        let (one, another) = (names.next(), names.next());
        assert!(one == Some(looks) || another == Some(looks));
        assert!(names.next().is_none());
        let record = PeerRecord {
            peer,
            seq: 0,
            expires_at: kani::any_where(|over| *over >= said),
            name: None,
            handle: None,
            addresses: Vec::new(),
        };
        assert!(!record.is_over(now));
        kani::cover!(another.is_none());
        kani::cover!(
            another == Some(looks),
            "for the other one the next week has begun"
        );
        kani::cover!(another.is_some() && one == Some(looks));
    }
}
