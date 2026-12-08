//! Shared bounded wire-encoding and verification helpers for discovery backends.

#![cfg_attr(
    not(any(feature = "lan", feature = "mainline", feature = "kad", feature = "nostr")),
    allow(dead_code)
)]

use fileshare_core::{
    discovery::{PeerRecord, SignedPeerRecord, MAX_RECORD_BYTES},
    store::now_secs,
    Error, PeerId, Result,
};

/// Maximum serialized [`SignedPeerRecord`] envelope size accepted from the network.
pub(crate) const MAX_WIRE_RECORD_BYTES: usize = MAX_RECORD_BYTES + 256;

/// Encode a [`SignedPeerRecord`] into bounded postcard bytes.
pub(crate) fn encode_signed_record(record: &SignedPeerRecord) -> Result<Vec<u8>> {
    if record.bytes.len() > MAX_RECORD_BYTES {
        return Err(Error::malformed("peer record bytes exceed MAX_RECORD_BYTES"));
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
        return Err(Error::malformed("signed peer record field size out of bounds"));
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
