//! Relay passes: signed grants that let a peer use a relay that is not open
//! to everyone.
//!
//! A relay trusts a set of *issuer* keys (its owner's device key, or a group
//! key shared by friends). An issuer signs a pass for one subject peer, with
//! an expiry and optional limits. The subject presents the pass when it
//! authenticates to a relay that lists the issuer in its challenge. The relay
//! checks the signature, the subject, the validity window and, if the pass is
//! bound to one relay, the relay's identity. Nothing else is needed: the relay
//! keeps no list of members, and the issuer can stay offline.
//!
//! ```text
//! text form = "fsrp1." || base64url(postcard(SignedRelayPass))
//! signature = Ed25519(issuer, "fileshare v2 relay pass\0" || postcard(RelayPassBody))
//! ```

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use fileshare_core::{id::PeerId, Identity};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub const PASS_CONTEXT: &[u8] = b"fileshare v2 relay pass\0";
pub const PASS_PREFIX: &str = "fsrp1.";
/// Upper bound on an encoded pass, to keep `auth` frames small.
pub const MAX_PASS_BYTES: usize = 512;
/// A peer presents at most this many passes per connection.
pub const MAX_PASSES_PER_AUTH: usize = 8;
pub const MAX_LABEL_LEN: usize = 64;

/// What the issuer grants. `None` limits mean "the relay's defaults".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPassBody {
    pub version: u8,
    pub issuer: PeerId,
    pub subject: PeerId,
    /// Only this relay accepts the pass. `None`: any relay trusting `issuer`.
    pub relay: Option<PeerId>,
    pub not_before: u64,
    pub not_after: u64,
    pub bytes_per_sec: Option<u64>,
    pub daily_bytes: Option<u64>,
    pub monthly_bytes: Option<u64>,
    pub max_channels: Option<u32>,
    /// Free-form note for the relay owner's logs, e.g. a group name.
    pub label: Option<String>,
}

/// Serialized as its text form in human-readable formats (JSON, TOML) and
/// as a struct in binary ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRelayPass {
    pub body: RelayPassBody,
    pub sig: [u8; 64],
}

mod serde_sig {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use serde_bytes::ByteArray;
    pub fn serialize<S: Serializer>(sig: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        ByteArray::new(*sig).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        Ok(ByteArray::<64>::deserialize(d)?.into_array())
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PassError {
    #[error("not a relay pass")]
    Malformed,
    #[error("unsupported relay pass version {0}")]
    Version(u8),
    #[error("relay pass signature is invalid")]
    Signature,
    #[error("relay pass was issued to another peer")]
    WrongSubject,
    #[error("relay pass is bound to another relay")]
    WrongRelay,
    #[error("relay pass is not valid yet")]
    NotYetValid,
    #[error("relay pass has expired")]
    Expired,
    #[error("relay pass issuer is not trusted here")]
    UntrustedIssuer,
}

fn signing_input(body: &RelayPassBody) -> Vec<u8> {
    let mut v = PASS_CONTEXT.to_vec();
    v.extend_from_slice(&postcard::to_allocvec(body).expect("pass body serializes"));
    v
}

impl RelayPassBody {
    /// A pass valid from now for `secs` seconds, with no extra limits.
    pub fn new(issuer: PeerId, subject: PeerId, now: u64, secs: u64) -> Self {
        Self {
            version: 1,
            issuer,
            subject,
            relay: None,
            not_before: now.saturating_sub(300), // tolerate clock skew
            not_after: now.saturating_add(secs),
            bytes_per_sec: None,
            daily_bytes: None,
            monthly_bytes: None,
            max_channels: None,
            label: None,
        }
    }

    /// Sign with the issuer's identity. Fails if `issuer` is not that identity.
    pub fn sign(mut self, issuer: &Identity) -> Result<SignedRelayPass, PassError> {
        if issuer.peer_id() != self.issuer {
            return Err(PassError::Signature);
        }
        if let Some(l) = &mut self.label {
            if l.len() > MAX_LABEL_LEN {
                let mut cut = MAX_LABEL_LEN;
                while !l.is_char_boundary(cut) {
                    cut -= 1;
                }
                l.truncate(cut);
            }
        }
        let sig = issuer.sign(&signing_input(&self));
        Ok(SignedRelayPass { body: self, sig })
    }
}

impl SignedRelayPass {
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(self).expect("pass serializes")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, PassError> {
        if b.len() > MAX_PASS_BYTES {
            return Err(PassError::Malformed);
        }
        let p: Self = postcard::from_bytes(b).map_err(|_| PassError::Malformed)?;
        if p.body.version != 1 {
            return Err(PassError::Version(p.body.version));
        }
        if p.body.label.as_ref().is_some_and(|l| l.len() > MAX_LABEL_LEN) {
            return Err(PassError::Malformed);
        }
        Ok(p)
    }

    /// Check the signature only.
    pub fn verify_signature(&self) -> Result<(), PassError> {
        self.body
            .issuer
            .verify(&signing_input(&self.body), &self.sig)
            .map_err(|_| PassError::Signature)
    }

    /// Full check by a relay with identity `relay` that trusts `issuers`.
    pub fn verify_for(
        &self,
        subject: &PeerId,
        relay: &PeerId,
        issuers: &[PeerId],
        now: u64,
    ) -> Result<(), PassError> {
        if !issuers.contains(&self.body.issuer) {
            return Err(PassError::UntrustedIssuer);
        }
        if self.body.subject != *subject {
            return Err(PassError::WrongSubject);
        }
        if self.body.relay.is_some_and(|r| r != *relay) {
            return Err(PassError::WrongRelay);
        }
        if now < self.body.not_before {
            return Err(PassError::NotYetValid);
        }
        if now >= self.body.not_after {
            return Err(PassError::Expired);
        }
        self.verify_signature()
    }
}

impl std::fmt::Display for SignedRelayPass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{PASS_PREFIX}{}", B64URL.encode(self.to_bytes()))
    }
}

impl FromStr for SignedRelayPass {
    type Err = PassError;
    fn from_str(s: &str) -> Result<Self, PassError> {
        let rest = s.trim().strip_prefix(PASS_PREFIX).ok_or(PassError::Malformed)?;
        if rest.len() > MAX_PASS_BYTES * 2 {
            return Err(PassError::Malformed);
        }
        let bytes = B64URL.decode(rest).map_err(|_| PassError::Malformed)?;
        Self::from_bytes(&bytes)
    }
}

impl Serialize for SignedRelayPass {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            // Binary formats get the struct form.
            #[derive(Serialize)]
            struct Raw<'a> {
                body: &'a RelayPassBody,
                #[serde(with = "serde_sig")]
                sig: &'a [u8; 64],
            }
            Raw { body: &self.body, sig: &self.sig }.serialize(s)
        }
    }
}

impl<'de> Deserialize<'de> for SignedRelayPass {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let s = String::deserialize(d)?;
            s.parse().map_err(serde::de::Error::custom)
        } else {
            #[derive(Deserialize)]
            struct Raw {
                body: RelayPassBody,
                #[serde(with = "serde_sig")]
                sig: [u8; 64],
            }
            let r = Raw::deserialize(d)?;
            Ok(Self { body: r.body, sig: r.sig })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_verify_and_reject() {
        let issuer = Identity::generate();
        let alice = Identity::generate().peer_id();
        let relay = Identity::generate().peer_id();
        let now = 1_800_000_000;
        let mut body = RelayPassBody::new(issuer.peer_id(), alice, now, 86_400);
        body.daily_bytes = Some(5 << 30);
        body.label = Some("friends".into());
        let pass = body.sign(&issuer).unwrap();

        let text = pass.to_string();
        assert!(text.starts_with(PASS_PREFIX));
        let back: SignedRelayPass = text.parse().unwrap();
        assert_eq!(back, pass);
        let json = serde_json::to_string(&pass).unwrap();
        assert_eq!(serde_json::from_str::<SignedRelayPass>(&json).unwrap(), pass);

        let trusted = [issuer.peer_id()];
        assert_eq!(pass.verify_for(&alice, &relay, &trusted, now), Ok(()));
        assert_eq!(
            pass.verify_for(&relay, &relay, &trusted, now),
            Err(PassError::WrongSubject)
        );
        assert_eq!(pass.verify_for(&alice, &relay, &[relay], now), Err(PassError::UntrustedIssuer));
        assert_eq!(
            pass.verify_for(&alice, &relay, &trusted, now + 86_400),
            Err(PassError::Expired)
        );
        assert_eq!(
            pass.verify_for(&alice, &relay, &trusted, now - 3_600),
            Err(PassError::NotYetValid)
        );

        // Tampering with any limit breaks the signature.
        let mut forged = pass.clone();
        forged.body.daily_bytes = None;
        assert_eq!(forged.verify_for(&alice, &relay, &trusted, now), Err(PassError::Signature));

        // Relay binding.
        let mut bound = RelayPassBody::new(issuer.peer_id(), alice, now, 60);
        bound.relay = Some(relay);
        let bound = bound.sign(&issuer).unwrap();
        assert_eq!(bound.verify_for(&alice, &relay, &trusted, now), Ok(()));
        assert_eq!(
            bound.verify_for(&alice, &alice, &trusted, now),
            Err(PassError::WrongRelay)
        );
    }

    #[test]
    fn only_the_issuer_can_sign() {
        let issuer = Identity::generate();
        let other = Identity::generate();
        let body = RelayPassBody::new(issuer.peer_id(), other.peer_id(), 0, 60);
        assert!(body.sign(&other).is_err());
    }

    #[test]
    fn rejects_garbage() {
        assert!("fsrp1.".parse::<SignedRelayPass>().is_err());
        assert!("nope".parse::<SignedRelayPass>().is_err());
        assert!(SignedRelayPass::from_bytes(&[0u8; 600]).is_err());
    }
}
