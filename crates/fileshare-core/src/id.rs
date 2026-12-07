//! Device identities.
//!
//! Every device owns an Ed25519 keypair. Its public key *is* its [`PeerId`];
//! there is no separate registry. Accounts (on our server, Blip, ...) merely
//! map human handles to sets of `PeerId`s.

use crate::{Error, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

const B32: data_encoding::Encoding = data_encoding::BASE32_NOPAD;

/// A device's public identity: an Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8; 64]) -> Result<()> {
        let key = VerifyingKey::from_bytes(&self.0)
            .map_err(|_| Error::Auth("invalid public key".into()))?;
        key.verify(msg, &Signature::from_bytes(sig))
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

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.key.sign(msg).to_bytes()
    }

    /// Load the identity stored at `path`, creating it (mode 0600) if absent.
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
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                }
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
    "dove", "dragon", "drift", "drum", "dune", "eagle", "easel", "echo", "elbow", "elder",
    "ember", "emoji", "envoy", "epoch", "equal", "fable", "falcon", "fancy", "feast", "fern",
    "ferry", "fiber", "field", "flame", "flint", "flute", "focus", "forge", "fossil", "frost",
    "fruit", "gamma", "garden", "gecko", "genie", "giant", "ginger", "glade", "globe", "glove",
    "goose", "grape", "gravy", "guava", "guide", "habit", "harbor", "hazel", "heron", "hippo",
    "honey", "hotel", "humor", "icon", "igloo", "inlet", "iris", "ivory", "jacket", "jaguar",
    "jelly", "jewel", "joker", "judge", "juice", "jumbo", "kayak", "kebab", "kettle", "kiosk",
    "kite", "koala", "label", "lagoon", "lance", "laser", "lemon", "lever", "lilac", "linen",
    "llama", "lotus", "lunar", "magnet", "mango", "maple", "marble", "medal", "melon", "metro",
    "mint", "mocha", "molar", "motel", "mural", "nacho", "navel", "nectar", "noble", "north",
    "novel", "oasis", "ocean", "olive", "omega", "onion", "opera", "orbit", "otter", "oxide",
    "paddle", "panda", "parade", "pastel", "peach", "pearl", "pepper", "piano", "pilot", "pixel",
    "plaza", "polar", "poppy", "prism", "pulse", "quartz", "quest", "quilt", "radar", "raven",
    "relic", "rhino", "ridge", "robin", "rocket", "rodeo", "royal", "ruby", "saddle", "salad",
    "salmon", "satin", "scout", "shark", "sierra", "silk", "sloth", "solar", "sonic", "spice",
    "squid", "stone", "sugar", "swan", "tango", "tiger", "toast", "topaz", "torch", "tulip",
    "tundra", "turbo", "ultra", "umbra", "union", "urban", "valley", "velvet", "venus", "viola",
    "vivid", "waffle", "walnut", "wasabi", "whale", "willow",
];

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
    fn signatures_bind_to_key() {
        let id = Identity::generate();
        let sig = id.sign(b"hello");
        id.peer_id().verify(b"hello", &sig).unwrap();
        assert!(id.peer_id().verify(b"hellp", &sig).is_err());
        assert!(Identity::generate().peer_id().verify(b"hello", &sig).is_err());
    }
}
