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
//! v1 text form = "fsrp1." || base64url(postcard(SignedRelayPassV1))
//! v2 text form = "fsrp2." || base64url(postcard(SignedRelayPassV2))
//! signature    = Ed25519(issuer, context || postcard(body))
//! ```

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use fileshare_core::{discovery::CLOCK_SLACK_SECS, id::PeerId, Identity};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

pub const PASS_CONTEXT: &[u8] = b"fileshare v2 relay pass\0";
pub const PASS_PREFIX: &str = "fsrp1.";
pub const PASS_CONTEXT_V2: &[u8] = b"fileshare v2 relay pass v2\0";
pub const PASS_PREFIX_V2: &str = "fsrp2.";
/// Upper bound on an encoded pass, to keep `auth` frames small.
pub const MAX_PASS_BYTES: usize = 512;
/// A peer presents at most this many passes per connection.
pub const MAX_PASSES_PER_AUTH: usize = 8;
pub const MAX_LABEL_LEN: usize = 64;
pub const MAX_GROUP_LEN: usize = 64;

/// What the issuer grants. `None` limits mean "the relay's defaults".
///
/// * `version == 1` (`fsrp1.`): bound to a single `Some(subject)` with no `group`.
/// * `version == 2` (`fsrp2.`): `subject: None` grants a common pass usable by any
///   peer, and `group: Some(name)` restricts the pass to relays in that group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPassBody {
    pub version: u8,
    pub issuer: PeerId,
    pub subject: Option<PeerId>,
    pub group: Option<String>,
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

/// Wire form for `fsrp1.` passes, kept exact for backward compatibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct WireV1Body {
    version: u8,
    issuer: PeerId,
    subject: PeerId,
    relay: Option<PeerId>,
    not_before: u64,
    not_after: u64,
    bytes_per_sec: Option<u64>,
    daily_bytes: Option<u64>,
    monthly_bytes: Option<u64>,
    max_channels: Option<u32>,
    label: Option<String>,
}

impl WireV1Body {
    fn from_body(b: &RelayPassBody) -> Result<Self, PassError> {
        let subject = b.subject.ok_or(PassError::Malformed)?;
        if b.version != 1 || b.group.is_some() {
            return Err(PassError::Malformed);
        }
        Ok(Self {
            version: 1,
            issuer: b.issuer,
            subject,
            relay: b.relay,
            not_before: b.not_before,
            not_after: b.not_after,
            bytes_per_sec: b.bytes_per_sec,
            daily_bytes: b.daily_bytes,
            monthly_bytes: b.monthly_bytes,
            max_channels: b.max_channels,
            label: b.label.clone(),
        })
    }

    fn into_body(self) -> RelayPassBody {
        RelayPassBody {
            version: self.version,
            issuer: self.issuer,
            subject: Some(self.subject),
            group: None,
            relay: self.relay,
            not_before: self.not_before,
            not_after: self.not_after,
            bytes_per_sec: self.bytes_per_sec,
            daily_bytes: self.daily_bytes,
            monthly_bytes: self.monthly_bytes,
            max_channels: self.max_channels,
            label: self.label,
        }
    }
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
    #[error("relay pass belongs to a different relay group")]
    WrongGroup,
    #[error("relay pass is not valid yet")]
    NotYetValid,
    #[error("relay pass has expired")]
    Expired,
    #[error("relay pass issuer is not trusted here")]
    UntrustedIssuer,
}

fn signing_input(body: &RelayPassBody) -> Result<Vec<u8>, PassError> {
    if body.version == 1 {
        let v1 = WireV1Body::from_body(body)?;
        let mut v = PASS_CONTEXT.to_vec();
        v.extend_from_slice(&postcard::to_allocvec(&v1).map_err(|_| PassError::Malformed)?);
        Ok(v)
    } else if body.version == 2 {
        let mut v = PASS_CONTEXT_V2.to_vec();
        v.extend_from_slice(&postcard::to_allocvec(body).map_err(|_| PassError::Malformed)?);
        Ok(v)
    } else {
        Err(PassError::Version(body.version))
    }
}

impl RelayPassBody {
    /// A `v1` (`fsrp1.`) pass valid from now for `secs` seconds for one `subject`.
    pub fn new(issuer: PeerId, subject: PeerId, now: u64, secs: u64) -> Self {
        Self {
            version: 1,
            issuer,
            subject: Some(subject),
            group: None,
            relay: None,
            not_before: now.saturating_sub(CLOCK_SLACK_SECS),
            not_after: now.saturating_add(secs),
            bytes_per_sec: None,
            daily_bytes: None,
            monthly_bytes: None,
            max_channels: None,
            label: None,
        }
    }

    /// A `v2` (`fsrp2.`) pass supporting optional subject (None = common pass)
    /// and optional operator group restriction.
    pub fn new_v2(
        issuer: PeerId,
        subject: Option<PeerId>,
        group: Option<String>,
        now: u64,
        secs: u64,
    ) -> Self {
        Self {
            version: 2,
            issuer,
            subject,
            group,
            relay: None,
            not_before: now.saturating_sub(CLOCK_SLACK_SECS),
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
            truncate_utf8(l, MAX_LABEL_LEN);
        }
        if let Some(g) = &mut self.group {
            let trimmed = g.trim().to_string();
            if trimmed.is_empty() || trimmed.len() > MAX_GROUP_LEN {
                return Err(PassError::Malformed);
            }
            *g = trimmed;
        }
        let input = signing_input(&self)?;
        let sig = issuer.sign(&input);
        Ok(SignedRelayPass { body: self, sig })
    }
}

fn truncate_utf8(s: &mut String, max_len: usize) {
    if s.len() > max_len {
        let mut cut = max_len;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

impl SignedRelayPass {
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.body.version == 1 {
            #[derive(Serialize)]
            struct RawV1<'a> {
                body: WireV1Body,
                #[serde(with = "serde_sig")]
                sig: &'a [u8; 64],
            }
            if let Ok(v1) = WireV1Body::from_body(&self.body) {
                return postcard::to_allocvec(&RawV1 {
                    body: v1,
                    sig: &self.sig,
                })
                .expect("pass serializes");
            }
        }
        #[derive(Serialize)]
        struct RawV2<'a> {
            body: &'a RelayPassBody,
            #[serde(with = "serde_sig")]
            sig: &'a [u8; 64],
        }
        postcard::to_allocvec(&RawV2 {
            body: &self.body,
            sig: &self.sig,
        })
        .expect("pass serializes")
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, PassError> {
        if b.len() > MAX_PASS_BYTES || b.is_empty() {
            return Err(PassError::Malformed);
        }
        match b[0] {
            1 => {
                #[derive(Deserialize)]
                struct RawV1 {
                    body: WireV1Body,
                    #[serde(with = "serde_sig")]
                    sig: [u8; 64],
                }
                let p: RawV1 = postcard::from_bytes(b).map_err(|_| PassError::Malformed)?;
                if p.body.version != 1 {
                    return Err(PassError::Version(p.body.version));
                }
                if p.body
                    .label
                    .as_ref()
                    .is_some_and(|l| l.len() > MAX_LABEL_LEN)
                {
                    return Err(PassError::Malformed);
                }
                Ok(Self {
                    body: p.body.into_body(),
                    sig: p.sig,
                })
            }
            2 => {
                #[derive(Deserialize)]
                struct RawV2 {
                    body: RelayPassBody,
                    #[serde(with = "serde_sig")]
                    sig: [u8; 64],
                }
                let p: RawV2 = postcard::from_bytes(b).map_err(|_| PassError::Malformed)?;
                if p.body.version != 2 {
                    return Err(PassError::Version(p.body.version));
                }
                if p.body
                    .label
                    .as_ref()
                    .is_some_and(|l| l.len() > MAX_LABEL_LEN)
                {
                    return Err(PassError::Malformed);
                }
                if p.body
                    .group
                    .as_ref()
                    .is_some_and(|g| g.trim().is_empty() || g.len() > MAX_GROUP_LEN)
                {
                    return Err(PassError::Malformed);
                }
                Ok(Self {
                    body: p.body,
                    sig: p.sig,
                })
            }
            v => Err(PassError::Version(v)),
        }
    }

    /// Check the signature only.
    pub fn verify_signature(&self) -> Result<(), PassError> {
        let input = signing_input(&self.body)?;
        self.body
            .issuer
            .verify(&input, &self.sig)
            .map_err(|_| PassError::Signature)
    }

    /// Full check by a relay with identity `relay` that trusts `issuers` and no groups.
    pub fn verify_for(
        &self,
        subject: &PeerId,
        relay: &PeerId,
        issuers: &[PeerId],
        now: u64,
    ) -> Result<(), PassError> {
        self.verify_for_groups(subject, relay, issuers, &[], now)
    }

    /// Full check by a relay with identity `relay`, trusted `issuers`, and operator `groups`.
    pub fn verify_for_groups(
        &self,
        subject: &PeerId,
        relay: &PeerId,
        issuers: &[PeerId],
        relay_groups: &[String],
        now: u64,
    ) -> Result<(), PassError> {
        if !issuers.contains(&self.body.issuer) {
            return Err(PassError::UntrustedIssuer);
        }
        if self.body.subject.is_some_and(|s| s != *subject) {
            return Err(PassError::WrongSubject);
        }
        if self.body.relay.is_some_and(|r| r != *relay) {
            return Err(PassError::WrongRelay);
        }
        if let Some(g) = &self.body.group {
            if !relay_groups.iter().any(|rg| rg == g) {
                return Err(PassError::WrongGroup);
            }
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
        let prefix = if self.body.version == 2 {
            PASS_PREFIX_V2
        } else {
            PASS_PREFIX
        };
        write!(f, "{prefix}{}", B64URL.encode(self.to_bytes()))
    }
}

impl FromStr for SignedRelayPass {
    type Err = PassError;
    fn from_str(s: &str) -> Result<Self, PassError> {
        let t = s.trim();
        let (want_v, rest) = if let Some(rest) = t.strip_prefix(PASS_PREFIX_V2) {
            (2u8, rest)
        } else if let Some(rest) = t.strip_prefix(PASS_PREFIX) {
            (1u8, rest)
        } else {
            return Err(PassError::Malformed);
        };
        if rest.len() > MAX_PASS_BYTES * 2 {
            return Err(PassError::Malformed);
        }
        let bytes = B64URL.decode(rest).map_err(|_| PassError::Malformed)?;
        let p = Self::from_bytes(&bytes)?;
        if p.body.version != want_v {
            return Err(PassError::Malformed);
        }
        Ok(p)
    }
}

impl Serialize for SignedRelayPass {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.collect_str(self)
        } else {
            serde_bytes::Bytes::new(&self.to_bytes()).serialize(s)
        }
    }
}

impl<'de> Deserialize<'de> for SignedRelayPass {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        if d.is_human_readable() {
            let s = String::deserialize(d)?;
            s.parse().map_err(serde::de::Error::custom)
        } else {
            let bytes = serde_bytes::ByteBuf::deserialize(d)?;
            Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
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
        assert_eq!(
            serde_json::from_str::<SignedRelayPass>(&json).unwrap(),
            pass
        );

        let trusted = [issuer.peer_id()];
        assert_eq!(pass.verify_for(&alice, &relay, &trusted, now), Ok(()));
        assert_eq!(
            pass.verify_for(&relay, &relay, &trusted, now),
            Err(PassError::WrongSubject)
        );
        assert_eq!(
            pass.verify_for(&alice, &relay, &[relay], now),
            Err(PassError::UntrustedIssuer)
        );
        assert_eq!(
            pass.verify_for(&alice, &relay, &trusted, now + 86_400),
            Err(PassError::Expired)
        );
        assert_eq!(
            pass.verify_for(&alice, &relay, &trusted, now - CLOCK_SLACK_SECS - 1),
            Err(PassError::NotYetValid)
        );

        // Tampering with any limit breaks the signature.
        let mut forged = pass.clone();
        forged.body.daily_bytes = None;
        assert_eq!(
            forged.verify_for(&alice, &relay, &trusted, now),
            Err(PassError::Signature)
        );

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
        assert!("fsrp2.".parse::<SignedRelayPass>().is_err());
        assert!("nope".parse::<SignedRelayPass>().is_err());
        assert!(SignedRelayPass::from_bytes(&[0u8; 600]).is_err());
    }

    #[test]
    fn v2_common_and_group_passes_verify() {
        let issuer = Identity::generate();
        let alice = Identity::generate().peer_id();
        let bob = Identity::generate().peer_id();
        let relay = Identity::generate().peer_id();
        let now = 1_800_000_000;
        let trusted = [issuer.peer_id()];

        // Common group pass works for both alice and bob on a relay advertising "crew".
        let pass = RelayPassBody::new_v2(issuer.peer_id(), None, Some("crew".into()), now, 3600)
            .sign(&issuer)
            .unwrap();
        let text = pass.to_string();
        assert!(text.starts_with(PASS_PREFIX_V2));
        assert_eq!(text.parse::<SignedRelayPass>().unwrap(), pass);

        let groups = vec!["crew".to_string()];
        assert_eq!(
            pass.verify_for_groups(&alice, &relay, &trusted, &groups, now),
            Ok(())
        );
        assert_eq!(
            pass.verify_for_groups(&bob, &relay, &trusted, &groups, now),
            Ok(())
        );
        assert_eq!(
            pass.verify_for_groups(&alice, &relay, &trusted, &["other".to_string()], now),
            Err(PassError::WrongGroup)
        );
        assert_eq!(
            pass.verify_for(&alice, &relay, &trusted, now),
            Err(PassError::WrongGroup)
        );
    }
}
