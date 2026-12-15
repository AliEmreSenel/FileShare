//! Sealed boxes: anonymous public-key encryption to a device's identity key.
//!
//! Used for tiny offline transfers that travel through an untrusted
//! mailbox. A box is opened only by the recipient's device key. The sender
//! is authenticated by the signed manifest inside, not by the box.
//!
//! The construction is ECIES over X25519, using the birationally equivalent
//! Montgomery form of the recipient's Ed25519 key (as libsodium's
//! `crypto_sign_ed25519_pk_to_curve25519` does):
//!
//! ```text
//! box    = "FSB1" || eph_pub(32) || ChaCha20-Poly1305(key, nonce = 0, aad = "FSB1" || eph_pub || recipient, msg)
//! shared = X25519(eph_secret, montgomery(recipient))
//! key    = BLAKE3-derive_key("fileshare v2 sealed box", shared || eph_pub || recipient)
//! ```
//!
//! Each ephemeral key is used exactly once, so the zero nonce is safe.

use crate::{id::PeerId, Error, Identity, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305,
};
use curve25519_dalek::montgomery::MontgomeryPoint;

const MAGIC: &[u8; 4] = b"FSB1";
const KDF_CONTEXT: &str = "fileshare v2 sealed box";
/// Fixed overhead of a sealed box: magic, ephemeral key and AEAD tag.
pub const SEAL_OVERHEAD: usize = 4 + 32 + 16;

fn recipient_point(recipient: &PeerId) -> Result<MontgomeryPoint> {
    let vk = ed25519_dalek::VerifyingKey::from_bytes(recipient.as_bytes())
        .map_err(|_| Error::malformed("recipient is not a valid Ed25519 key"))?;
    Ok(vk.to_montgomery())
}

fn derive(
    shared: &MontgomeryPoint,
    eph: &[u8; 32],
    recipient: &PeerId,
) -> Result<ChaCha20Poly1305> {
    if shared.as_bytes() == &[0u8; 32] {
        return Err(Error::Auth("sealed box: low-order point".into()));
    }
    let mut h = blake3::Hasher::new_derive_key(KDF_CONTEXT);
    h.update(shared.as_bytes());
    h.update(eph);
    h.update(recipient.as_bytes());
    let key: [u8; 32] = *h.finalize().as_bytes();
    ChaCha20Poly1305::new_from_slice(&key).map_err(|_| Error::Other("sealed box key".into()))
}

fn aad(eph: &[u8; 32], recipient: &PeerId) -> Vec<u8> {
    let mut a = MAGIC.to_vec();
    a.extend_from_slice(eph);
    a.extend_from_slice(recipient.as_bytes());
    a
}

/// Encrypt `msg` so that only `recipient` can read it.
pub fn seal(recipient: &PeerId, msg: &[u8]) -> Result<Vec<u8>> {
    let point = recipient_point(recipient)?;
    let mut eph_secret = [0u8; 32];
    getrandom::fill(&mut eph_secret).map_err(|e| Error::Other(format!("randomness: {e}")))?;
    let eph_pub = MontgomeryPoint::mul_base_clamped(eph_secret).to_bytes();
    let shared = point.mul_clamped(eph_secret);
    let cipher = derive(&shared, &eph_pub, recipient)?;
    let nonce = [0u8; 12];
    let ct = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg,
                aad: &aad(&eph_pub, recipient),
            },
        )
        .map_err(|_| Error::Other("sealed box encryption failed".into()))?;
    let mut out = Vec::with_capacity(SEAL_OVERHEAD + msg.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a box addressed to `identity`.
pub fn open(identity: &Identity, sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < SEAL_OVERHEAD || &sealed[..4] != MAGIC {
        return Err(Error::malformed("not a sealed box"));
    }
    let eph_pub: [u8; 32] = sealed[4..36].try_into().expect("length checked");
    let me = identity.peer_id();
    let shared = MontgomeryPoint(eph_pub).mul_clamped(identity.x25519_scalar());
    let cipher = derive(&shared, &eph_pub, &me)?;
    let nonce = [0u8; 12];
    cipher
        .decrypt(
            &nonce.into(),
            Payload {
                msg: &sealed[36..],
                aad: &aad(&eph_pub, &me),
            },
        )
        .map_err(|_| Error::Auth("sealed box does not open with this identity".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_isolation() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let msg = b"tiny offline transfer".to_vec();
        let b = seal(&bob.peer_id(), &msg).unwrap();
        assert_eq!(b.len(), msg.len() + SEAL_OVERHEAD);
        assert_eq!(open(&bob, &b).unwrap(), msg);
        assert!(open(&alice, &b).is_err(), "only the recipient opens it");
        // Every byte is authenticated.
        for i in 0..b.len() {
            let mut t = b.clone();
            t[i] ^= 0x40;
            assert!(open(&bob, &t).is_err(), "flip at {i} undetected");
        }
        // Fresh ephemeral key each time.
        assert_ne!(seal(&bob.peer_id(), &msg).unwrap(), b);
    }

    #[test]
    fn rejects_garbage() {
        let bob = Identity::generate();
        assert!(open(&bob, b"").is_err());
        assert!(open(&bob, &[0u8; 100]).is_err());
        let mut b = seal(&bob.peer_id(), b"x").unwrap();
        b[4..36].fill(0); // low-order ephemeral point
        assert!(open(&bob, &b).is_err());
    }
}
