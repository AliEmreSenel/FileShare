//! Device identities.
//!
//! Every device owns an Ed25519 keypair. Its public key *is* its [`PeerId`];
//! there is no separate registry. Accounts (on our server, ...) merely
//! map human handles to sets of `PeerId`s.

use crate::{Error, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::{fmt, str::FromStr};

const B32: data_encoding::Encoding = data_encoding::BASE32_NOPAD;

/// What a device's key signs something for. That's what the signed text starts with,
/// so a signature for one is worth nothing for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Purpose {
    /// Who it is, to who it's connected to.
    Handshake,
    /// Where it is, and what it's called.
    Record,
    /// To get in at a server known by its key.
    LoginByKey,
    /// To get in at a server only known by its name.
    LoginByName,
    /// Someone may use a relay.
    Pass,
    /// The same, maybe for anyone.
    PassForAnyone,
    /// It relays for others.
    Relays,
    /// Whatever a module likes, after its ID and a zero.
    Module,
}

impl Purpose {
    const fn start(self) -> &'static [u8] {
        match self {
            Self::Handshake => b"fileshare v2 noise identity\0",
            Self::Record => b"fileshare v2 peer record\0",
            Self::LoginByKey => b"fileshare v2 rendezvous login\0",
            Self::LoginByName => b"fileshare v2 rendezvous auth\0",
            Self::Pass => b"fileshare v2 relay pass\0",
            Self::PassForAnyone => b"fileshare v2 relay pass v2\0",
            Self::Relays => b"fileshare relay announcement v2\0",
            Self::Module => b"fileshare module\0",
        }
    }

    /// What's really signed.
    fn text(self, data: &[&[u8]]) -> Vec<u8> {
        let mut all = self.start().to_vec();
        data.iter().for_each(|some| all.extend_from_slice(some));
        all
    }
}

/// A device's public identity: an Ed25519 public key.
///
/// Serialises as its base32 string in human-readable formats (JSON, TOML)
/// and as 32 raw bytes in binary formats (the wire protocol).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct PeerId(pub [u8; 32]);

crate::id::fixed_id_serde!(PeerId, 32);

impl PeerId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether it's from this device's key, for this purpose and data.
    pub fn verify(&self, what: Purpose, data: &[&[u8]], sig: &[u8; 64]) -> Result<()> {
        let key = VerifyingKey::from_bytes(&self.0)
            .map_err(|_| Error::Auth("invalid public key".into()))?;
        key.verify(&what.text(data), &Signature::from_bytes(sig))
            .map_err(|_| Error::Auth("bad signature".into()))
    }

    /// Short, human-comparable fingerprint (e.g. `K3QF-7XZA-M2PD-0R9C`).
    pub fn fingerprint(&self) -> String {
        let h = blake3::derive_key("fileshare v2 fingerprint", &self.0);
        let s = B32.encode(&h[..10]);
        s.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Short authentication string for two peers: identical on both sides
    /// regardless of order. Rendered as words so humans can compare aloud.
    pub fn sas(a: &PeerId, b: &PeerId) -> String {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&lo.0);
        input[32..].copy_from_slice(&hi.0);
        let h = blake3::derive_key("fileshare v2 sas", &input);
        h[..5]
            .iter()
            .map(|b| SAS_WORDS[*b as usize])
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&B32.encode(&self.0).to_ascii_lowercase())
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.to_string();
        write!(f, "PeerId({}…)", &s[..10])
    }
}

impl FromStr for PeerId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let bytes = B32
            .decode(s.trim().to_ascii_uppercase().as_bytes())
            .map_err(|_| Error::malformed("peer id is not base32"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::malformed("peer id must be 32 bytes"))?;
        VerifyingKey::from_bytes(&arr).map_err(|_| Error::malformed("not an ed25519 key"))?;
        Ok(PeerId(arr))
    }
}

/// A device's secret identity.
#[derive(Clone)]
pub struct Identity {
    key: SigningKey,
}

impl Identity {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        Self::from_seed(seed)
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn seed(&self) -> [u8; 32] {
        self.key.to_bytes()
    }

    pub fn peer_id(&self) -> PeerId {
        PeerId(self.key.verifying_key().to_bytes())
    }

    /// Sign `data`, one after the other. If that leaves open where one of them ends,
    /// their lengths have to be fixed.
    pub fn sign(&self, what: Purpose, data: &[&[u8]]) -> [u8; 64] {
        self.key.sign(&what.text(data)).to_bytes()
    }

    /// Load the identity stored at `path`, creating it if absent.
    pub fn load_or_create(path: &std::path::Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => {
                let seed: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::malformed("identity file must be 32 bytes"))?;
                Ok(Self::from_seed(seed))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let id = Self::generate();
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                crate::store::write_atomic(path, &id.seed())?;
                Ok(id)
            }
            Err(e) => Err(e.into()),
        }
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({:?})", self.peer_id())
    }
}

pub(crate) fn sas_word(b: u8) -> &'static str {
    SAS_WORDS[b as usize]
}

/// 256 short, phonetically distinct words for SAS rendering.
const SAS_WORDS: [&str; 256] = [
    "acid", "acorn", "actor", "adobe", "agent", "alarm", "album", "alpha", "amber", "angle",
    "apple", "apron", "arena", "arrow", "atlas", "audio", "bacon", "badge", "baker", "bamboo",
    "banjo", "baron", "basil", "beach", "bench", "berry", "bison", "blade", "blaze", "bloom",
    "board", "bolt", "bonus", "boxer", "brain", "brick", "bride", "brook", "brush", "bugle",
    "cabin", "cable", "cactus", "camel", "canal", "candy", "canoe", "cargo", "carol", "cedar",
    "chalk", "charm", "chess", "chief", "cider", "cigar", "civic", "clay", "cliff", "clock",
    "cloud", "clown", "coach", "cobra", "cocoa", "comet", "coral", "couch", "crane", "crown",
    "cubic", "curry", "daisy", "dance", "delta", "denim", "depot", "diary", "disco", "dodge",
    "dove", "dragon", "drift", "drum", "dune", "eagle", "easel", "echo", "elbow", "elder", "ember",
    "emoji", "envoy", "epoch", "equal", "fable", "falcon", "fancy", "feast", "fern", "ferry",
    "fiber", "field", "flame", "flint", "flute", "focus", "forge", "fossil", "frost", "fruit",
    "gamma", "garden", "gecko", "genie", "giant", "ginger", "glade", "globe", "glove", "goose",
    "grape", "gravy", "guava", "guide", "habit", "harbor", "hazel", "heron", "hippo", "honey",
    "hotel", "humor", "icon", "igloo", "inlet", "iris", "ivory", "jacket", "jaguar", "jelly",
    "jewel", "joker", "judge", "juice", "jumbo", "kayak", "kebab", "kettle", "kiosk", "kite",
    "koala", "label", "lagoon", "lance", "laser", "lemon", "lever", "lilac", "linen", "llama",
    "lotus", "lunar", "magnet", "mango", "maple", "marble", "medal", "melon", "metro", "mint",
    "mocha", "molar", "motel", "mural", "nacho", "navel", "nectar", "noble", "north", "novel",
    "oasis", "ocean", "olive", "omega", "onion", "opera", "orbit", "otter", "oxide", "paddle",
    "panda", "parade", "pastel", "peach", "pearl", "pepper", "piano", "pilot", "pixel", "plaza",
    "polar", "poppy", "prism", "pulse", "quartz", "quest", "quilt", "radar", "raven", "relic",
    "rhino", "ridge", "robin", "rocket", "rodeo", "royal", "ruby", "saddle", "salad", "salmon",
    "satin", "scout", "shark", "sierra", "silk", "sloth", "solar", "sonic", "spice", "squid",
    "stone", "sugar", "swan", "tango", "tiger", "toast", "topaz", "torch", "tulip", "tundra",
    "turbo", "ultra", "umbra", "union", "urban", "valley", "velvet", "venus", "viola", "vivid",
    "waffle", "walnut", "wasabi", "whale", "willow",
];

/// Serde for fixed-size byte identifiers: a string (via Display/FromStr) in
/// human-readable formats, raw bytes otherwise. JSON input may also be a
/// byte array, for compatibility with state written by older builds.
macro_rules! fixed_id_serde {
    ($t:ty, $n:expr) => {
        impl serde::Serialize for $t {
            fn serialize<S: serde::Serializer>(
                &self,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.collect_str(self)
                } else {
                    serde::Serialize::serialize(&self.0, s)
                }
            }
        }
        impl<'de> serde::Deserialize<'de> for $t {
            fn deserialize<D: serde::Deserializer<'de>>(
                d: D,
            ) -> std::result::Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = $t;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        write!(f, "{} as a string or {} bytes", stringify!($t), $n)
                    }
                    fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<$t, E> {
                        v.parse().map_err(E::custom)
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut a: A,
                    ) -> std::result::Result<$t, A::Error> {
                        let mut b = [0u8; $n];
                        for (i, x) in b.iter_mut().enumerate() {
                            *x = a
                                .next_element()?
                                .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                        }
                        if a.next_element::<u8>()?.is_some() {
                            return Err(serde::de::Error::invalid_length($n + 1, &self));
                        }
                        Ok(Self::Value::from_bytes(b))
                    }
                }
                if d.is_human_readable() {
                    d.deserialize_any(V)
                } else {
                    <[u8; $n] as serde::Deserialize>::deserialize(d).map(<$t>::from_bytes)
                }
            }
        }
    };
}
pub(crate) use fixed_id_serde;

impl PeerId {
    fn from_bytes(b: [u8; 32]) -> Self {
        PeerId(b)
    }
}

#[cfg(kani)]
pub mod proofs {
    use super::*;

    /// Signatures that nobody can forge: only what's been signed with a key is. That's one thing
    /// here, whichever it is, as only one signature is ever looked at.
    #[derive(Clone, Copy, kani::Arbitrary)]
    pub struct Signed {
        pub by: PeerId,
        pub what: Purpose,
        data: [u8; 64],
        len: u8,
    }

    impl Signed {
        pub fn data(&self) -> &[u8] {
            &self.data[..usize::from(self.len).min(64)]
        }
    }

    pub static mut SIGNED: Option<Signed> = None;

    /// In place of [`PeerId::verify`].
    pub fn ideal(by: &PeerId, what: Purpose, data: &[&[u8]], _: &[u8; 64]) -> Result<()> {
        // Nothing else runs here.
        let Some(is) = (unsafe { SIGNED }) else {
            return Err(Error::Closed);
        };
        let mut rest = is.data();
        for some in data {
            match rest.split_at_checked(some.len()) {
                Some((first, more)) if first == *some => rest = more,
                _ => return Err(Error::Closed),
            }
        }
        let is = is.by == *by && is.what == what && rest.is_empty();
        is.then_some(()).ok_or(Error::Closed)
    }

    /// Two purposes, or other data, are never the same text: more than this is never needed to
    /// make up for the longest start. And TLS, which has the same key sign for a relay
    /// (`quic::identity_certificate`), signs what starts with a space or a 0x30.
    #[kani::proof]
    #[kani::unwind(50)]
    fn a_signature_means_one_thing() {
        let (a, b): (Purpose, Purpose) = (kani::any(), kani::any());
        let (x, y): ([u8; 16], [u8; 16]) = (kani::any(), kani::any());
        let (to_x, to_y) = (kani::any_where(|n| *n <= 16), kani::any_where(|n| *n <= 16));
        let (x, y): (&[u8], &[u8]) = (&x[..to_x], &y[..to_y]);
        let (one, other) = (a.text(&[x]), b.text(&[y]));
        assert!(one[0] == b'f');
        assert!(one != other || a == b && x == y);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_id_roundtrip_and_sas_symmetry() {
        let a = Identity::generate().peer_id();
        let b = Identity::generate().peer_id();
        assert_eq!(a, a.to_string().parse().unwrap());
        assert_eq!(PeerId::sas(&a, &b), PeerId::sas(&b, &a));
        assert_ne!(PeerId::sas(&a, &b), PeerId::sas(&a, &a));
        assert_eq!(a.fingerprint().len(), 19);
    }

    #[test]
    fn ids_are_strings_in_json_and_bytes_on_the_wire() {
        let p = Identity::generate().peer_id();
        let j = serde_json::to_string(&p).unwrap();
        assert_eq!(j, format!("\"{p}\""));
        assert_eq!(serde_json::from_str::<PeerId>(&j).unwrap(), p);
        // Older state files stored byte arrays.
        let arr = serde_json::to_string(&p.0).unwrap();
        assert_eq!(serde_json::from_str::<PeerId>(&arr).unwrap(), p);
        assert_eq!(postcard::to_stdvec(&p).unwrap(), p.0.to_vec());
        let t = crate::manifest::TransferId([9; 16]);
        assert_eq!(
            serde_json::to_string(&t).unwrap(),
            "\"09090909090909090909090909090909\""
        );
        assert_eq!(postcard::to_stdvec(&t).unwrap(), vec![9; 16]);
    }

    #[test]
    fn signatures_bind_to_key() {
        let id = Identity::generate();
        let sig = id.sign(Purpose::Record, &[b"hello"]);
        let is = |who: &Identity, what, data: &[u8]| who.peer_id().verify(what, &[data], &sig);
        is(&id, Purpose::Record, b"hello").unwrap();
        assert!(is(&id, Purpose::Record, b"hellp").is_err());
        assert!(is(&id, Purpose::Module, b"hello").is_err());
        assert!(is(&Identity::generate(), Purpose::Record, b"hello").is_err());
    }
}
