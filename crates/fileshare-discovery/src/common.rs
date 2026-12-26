//! Shared bounded wire-encoding and verification helpers for discovery backends.

#![cfg_attr(
    not(any(
        feature = "lan",
        feature = "mainline",
        feature = "kad",
        feature = "nostr"
    )),
    allow(dead_code)
)]

use fileshare_core::{
    discovery::{PeerRecord, SignedPeerRecord, CLOCK_SLACK_SECS, MAX_RECORD_BYTES},
    store::now_secs,
    Error, Identity, PeerId, Result,
};
use serde::{Deserialize, Serialize};

pub const RELAY_ANNOUNCE_CONTEXT: &[u8] = b"fileshare relay announcement v1\0";
/// An announcement says no more addresses than this.
pub const MAX_RELAY_URLS: usize = 8;
pub const RELAY_ANNOUNCE_TTL_SECS: u64 = 7200;
const MAX_RELAY_ANNOUNCE_BYTES: usize = 2048;

/// Signed relay announcement shared across DHT, Nostr (`kind: 30079`), LAN, and
/// verified contacts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAnnouncement {
    pub peer: PeerId,
    pub urls: Vec<String>,
    pub groups: Vec<String>,
    pub access: String,
    pub ts: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayAnnouncement {
    pub bytes: Vec<u8>,
    pub sig: Vec<u8>,
}

impl RelayAnnouncement {
    pub fn validate(&self, now: u64) -> Result<()> {
        if self.expires_at.saturating_add(CLOCK_SLACK_SECS) <= now {
            return Err(Error::malformed("relay announcement expired"));
        }
        if self.urls.is_empty() || self.urls.len() > MAX_RELAY_URLS {
            return Err(Error::malformed(
                "relay announcement url count out of bounds",
            ));
        }
        for u in &self.urls {
            if u.len() > 256
                || !(u.starts_with("ws://") || u.starts_with("wss://") || u.starts_with("quic://"))
            {
                return Err(Error::malformed("invalid relay announcement url"));
            }
        }
        if self.groups.len() > 16 {
            return Err(Error::malformed("too many relay announcement groups"));
        }
        for g in &self.groups {
            if g.trim().is_empty() || g.len() > 64 {
                return Err(Error::malformed("invalid relay announcement group"));
            }
        }
        if !matches!(self.access.as_str(), "open" | "allowlist" | "pass") {
            return Err(Error::malformed("invalid relay access policy string"));
        }
        Ok(())
    }

    pub fn sign(&self, identity: &Identity) -> Result<SignedRelayAnnouncement> {
        if identity.peer_id() != self.peer {
            return Err(Error::Auth("relay announcement signer mismatch".into()));
        }
        self.validate(0)?;
        let bytes = postcard::to_stdvec(self)?;
        if bytes.len() > MAX_RELAY_ANNOUNCE_BYTES {
            return Err(Error::malformed("relay announcement too large"));
        }
        let mut msg = Vec::with_capacity(RELAY_ANNOUNCE_CONTEXT.len() + bytes.len());
        msg.extend_from_slice(RELAY_ANNOUNCE_CONTEXT);
        msg.extend_from_slice(&bytes);
        let sig = identity.sign(&msg).to_vec();
        Ok(SignedRelayAnnouncement { bytes, sig })
    }
}

impl SignedRelayAnnouncement {
    pub fn verify(&self, now: u64) -> Result<RelayAnnouncement> {
        if self.bytes.len() > MAX_RELAY_ANNOUNCE_BYTES {
            return Err(Error::malformed("relay announcement exceeds max size"));
        }
        let sig: [u8; 64] = self
            .sig
            .as_slice()
            .try_into()
            .map_err(|_| Error::malformed("relay announcement signature must be 64 bytes"))?;
        let ann: RelayAnnouncement = postcard::from_bytes(&self.bytes)?;
        let mut msg = Vec::with_capacity(RELAY_ANNOUNCE_CONTEXT.len() + self.bytes.len());
        msg.extend_from_slice(RELAY_ANNOUNCE_CONTEXT);
        msg.extend_from_slice(&self.bytes);
        ann.peer.verify(&msg, &sig)?;
        ann.validate(now)?;
        Ok(ann)
    }
}

/// Maximum serialized [`SignedPeerRecord`] envelope size accepted from the network.
pub(crate) const MAX_WIRE_RECORD_BYTES: usize = MAX_RECORD_BYTES + 256;

/// Encode a [`SignedPeerRecord`] into bounded postcard bytes.
pub(crate) fn encode_signed_record(record: &SignedPeerRecord) -> Result<Vec<u8>> {
    if record.bytes.len() > MAX_RECORD_BYTES {
        return Err(Error::malformed(
            "peer record bytes exceed MAX_RECORD_BYTES",
        ));
    }
    if record.sig.len() != 64 {
        return Err(Error::malformed("peer record signature must be 64 bytes"));
    }
    let encoded = postcard::to_stdvec(record)?;
    if encoded.len() > MAX_WIRE_RECORD_BYTES {
        return Err(Error::malformed("encoded signed peer record too large"));
    }
    Ok(encoded)
}

/// Decode and cryptographically verify a postcard-encoded [`SignedPeerRecord`].
///
/// Enforces bounded input size before deserializing and checks signature and
/// expiration via [`SignedPeerRecord::verify`].
pub(crate) fn decode_and_verify_record(
    raw: &[u8],
    now: u64,
    expected_peer: Option<&PeerId>,
) -> Result<(SignedPeerRecord, PeerRecord)> {
    if raw.len() > MAX_WIRE_RECORD_BYTES {
        return Err(Error::malformed("wire peer record exceeds size limit"));
    }
    let signed: SignedPeerRecord = postcard::from_bytes(raw)?;
    if signed.bytes.len() > MAX_RECORD_BYTES || signed.sig.len() != 64 {
        return Err(Error::malformed(
            "signed peer record field size out of bounds",
        ));
    }
    let verified = signed.verify(now)?;
    if let Some(expected) = expected_peer {
        if &verified.peer != expected {
            return Err(Error::Auth("peer record id mismatch".into()));
        }
    }
    Ok((signed, verified))
}

/// Verify a [`SignedPeerRecord`] against the current wall-clock time.
pub(crate) fn verify_now(
    record: &SignedPeerRecord,
    expected_peer: Option<&PeerId>,
) -> Result<PeerRecord> {
    let verified = record.verify(now_secs())?;
    if let Some(expected) = expected_peer {
        if &verified.peer != expected {
            return Err(Error::Auth("peer record id mismatch".into()));
        }
    }
    Ok(verified)
}

/// Validate a nameplate identifier for length and safe characters.
#[cfg(any(feature = "lan", feature = "mainline"))]
pub(crate) fn validate_nameplate(nameplate: &str) -> Result<()> {
    if nameplate.is_empty() || nameplate.len() > 64 {
        return Err(Error::malformed("nameplate length must be 1..=64"));
    }
    if !nameplate
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Error::malformed("nameplate contains invalid characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_relay_announcement_roundtrip_and_bounds() {
        let id = Identity::generate();
        let now = now_secs();
        let ann = RelayAnnouncement {
            peer: id.peer_id(),
            urls: vec!["wss://relay.example:7480/v2/ws".into()],
            groups: vec!["friends".into()],
            access: "pass".into(),
            ts: now,
            expires_at: now + 3600,
        };
        let signed = ann.sign(&id).unwrap();
        assert_eq!(signed.verify(now).unwrap(), ann);
        // A clock may be wrong.
        assert!(signed.verify(now + 4000).is_ok());
        assert!(signed.verify(now + 3600 + CLOCK_SLACK_SECS).is_err());

        let mut forged = signed.clone();
        forged.bytes[0] ^= 1;
        assert!(forged.verify(now).is_err());
    }
}
