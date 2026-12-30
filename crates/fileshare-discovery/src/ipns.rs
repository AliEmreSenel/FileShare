//! Peer records as IPNS records, the only kind of signed value public IPFS
//! (Amino) DHT nodes store besides public keys.
//!
//! A device's name for the week ([`fileshare_core::hidden`]) is an Ed25519 key,
//! which libp2p inlines in its peer id, so the IPNS name of a peer follows from
//! its FileShare id alone and needs no `/pk/` record. The record's value is the
//! path `/ipfs/<CIDv1 raw, identity multihash>` whose digest is the encrypted
//! postcard signed peer record. DHT nodes check the IPNS signature and expiry;
//! readers check the inner record's own signature as for any backend.
//!
//! Records carry the V2 signature over the DAG-CBOR `data` and the matching
//! V1 fields (without a V1 signature), which every validator since 2021
//! accepts. See <https://specs.ipfs.tech/ipns/ipns-record/>.

use crate::common::{decode_and_verify_record, encode_signed_record};
use fileshare_core::{
    discovery::{PeerRecord, SignedPeerRecord, CLOCK_SLACK_SECS},
    hidden::{Disguise, Hidden},
    Error, Identity, PeerId, Result,
};

/// Largest IPNS record DHT nodes accept.
pub const MAX_IPNS_RECORD_BYTES: usize = 10 * 1024;
/// How long resolvers may cache the record, in nanoseconds (5 minutes).
const TTL_NANOS: u64 = 300 * 1_000_000_000;
const VALUE_PREFIX: &str = "/ipfs/b";
/// CIDv1, raw codec, identity multihash.
const CID_PREFIX: [u8; 3] = [0x01, 0x55, 0x00];

/// The libp2p peer id of an Ed25519 key: an identity multihash over the
/// protobuf `PublicKey { Type: Ed25519, Data: key }`.
pub fn libp2p_peer_id_bytes(peer: &PeerId) -> [u8; 38] {
    let mut out = [0u8; 38];
    out[..6].copy_from_slice(&[0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
    out[6..].copy_from_slice(peer.as_bytes());
    out
}

/// DHT key of the IPNS record of who goes by `name`: `/ipns/<binary peer id>`.
pub fn record_key(name: &PeerId) -> Vec<u8> {
    let mut key = b"/ipns/".to_vec();
    key.extend_from_slice(&libp2p_peer_id_bytes(name));
    key
}

/// Wrap `record` (signed by `identity`), encrypted, in an IPNS record signed
/// by it as `me`. `parsed` is the verified content of `record`. Without some of
/// its addresses, if there are too many for it.
pub fn encode(
    identity: &Identity,
    me: &Disguise,
    record: &SignedPeerRecord,
    parsed: &PeerRecord,
) -> Result<Vec<u8>> {
    let encode = |record: &SignedPeerRecord| wrap(me, record, parsed);
    encode(record).or_else(|_| parsed.sign_fitting(identity, encode))
}

fn wrap(me: &Disguise, record: &SignedPeerRecord, parsed: &PeerRecord) -> Result<Vec<u8>> {
    let inner = me.hidden.seal(&encode_signed_record(record)?)?;
    let mut cid = CID_PREFIX.to_vec();
    put_varint(&mut cid, inner.len() as u64);
    cid.extend_from_slice(&inner);
    let value = format!("{VALUE_PREFIX}{}", base32_lower(&cid)).into_bytes();
    // Those who keep it refuse what's out of date by their clock.
    let validity = rfc3339(parsed.expires_at.saturating_add(CLOCK_SLACK_SECS)).into_bytes();
    let seq = parsed.seq;

    // DAG-CBOR map, keys in length-then-bytewise order.
    let mut data = vec![0xa5];
    cbor_text(&mut data, "TTL");
    cbor_head(&mut data, 0, TTL_NANOS);
    cbor_text(&mut data, "Value");
    cbor_bytes(&mut data, &value);
    cbor_text(&mut data, "Sequence");
    cbor_head(&mut data, 0, seq);
    cbor_text(&mut data, "Validity");
    cbor_bytes(&mut data, &validity);
    cbor_text(&mut data, "ValidityType");
    cbor_head(&mut data, 0, 0);

    let mut msg = b"ipns-signature:".to_vec();
    msg.extend_from_slice(&data);
    let sig = me.sign(&msg)?;

    let mut out = Vec::with_capacity(2 * value.len() + data.len() + 128);
    pb_bytes(&mut out, 1, &value);
    pb_varint(&mut out, 3, 0); // ValidityType EOL
    pb_bytes(&mut out, 4, &validity);
    pb_varint(&mut out, 5, seq);
    pb_varint(&mut out, 6, TTL_NANOS);
    pb_bytes(&mut out, 8, &sig);
    pb_bytes(&mut out, 9, &data);
    if out.len() > MAX_IPNS_RECORD_BYTES {
        return Err(Error::malformed("peer record too large for an IPNS record"));
    }
    Ok(out)
}

/// Extract and verify the peer record inside an IPNS record found where
/// `expected` is `hidden`.
pub fn decode(
    raw: &[u8],
    now: u64,
    expected: &PeerId,
    hidden: &Hidden,
) -> Result<SignedPeerRecord> {
    if raw.len() > MAX_IPNS_RECORD_BYTES {
        return Err(Error::malformed("IPNS record too large"));
    }
    let value = pb_field(raw, 1).ok_or_else(|| Error::malformed("IPNS record has no value"))?;
    let text = std::str::from_utf8(value)
        .ok()
        .and_then(|v| v.strip_prefix(VALUE_PREFIX))
        .ok_or_else(|| Error::malformed("IPNS value is not a FileShare record"))?;
    let cid = data_encoding::BASE32_NOPAD
        .decode(text.to_ascii_uppercase().as_bytes())
        .map_err(|_| Error::malformed("IPNS value is not base32"))?;
    let rest = cid
        .strip_prefix(&CID_PREFIX[..])
        .ok_or_else(|| Error::malformed("IPNS value is not an inline CID"))?;
    let (len, used) = get_varint(rest).ok_or_else(|| Error::malformed("bad CID length"))?;
    let inner = &rest[used..];
    if inner.len() as u64 != len {
        return Err(Error::malformed("bad CID length"));
    }
    let inner = hidden.open(inner);
    let inner = inner.ok_or_else(|| Error::Auth("not from that device".into()))?;
    decode_and_verify_record(&inner, now, Some(expected)).map(|(rec, _)| rec)
}

fn base32_lower(b: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(b).to_ascii_lowercase()
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a Unix time.
fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn get_varint(b: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &byte) in b.iter().enumerate().take(10) {
        v |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

fn pb_varint(out: &mut Vec<u8>, field: u64, v: u64) {
    put_varint(out, field << 3);
    put_varint(out, v);
}

fn pb_bytes(out: &mut Vec<u8>, field: u64, b: &[u8]) {
    put_varint(out, (field << 3) | 2);
    put_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// The first length-delimited field `want` of a protobuf message.
fn pb_field(mut b: &[u8], want: u64) -> Option<&[u8]> {
    while !b.is_empty() {
        let (tag, n) = get_varint(b)?;
        b = &b[n..];
        match tag & 7 {
            0 => b = &b[get_varint(b)?.1..],
            1 => b = b.get(8..)?,
            5 => b = b.get(4..)?,
            2 => {
                let (len, n) = get_varint(b)?;
                let len = usize::try_from(len).ok()?;
                let body = b.get(n..n.checked_add(len)?)?;
                if tag >> 3 == want {
                    return Some(body);
                }
                b = &b[n + len..];
            }
            _ => return None,
        }
    }
    None
}

fn cbor_head(out: &mut Vec<u8>, major: u8, v: u64) {
    let m = major << 5;
    match v {
        0..=23 => out.push(m | v as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, v as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(v as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(v as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&v.to_be_bytes());
        }
    }
}

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    cbor_head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    cbor_head(out, 2, b.len() as u64);
    out.extend_from_slice(b);
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::{hidden::weeks, store::now_secs, transport::Address};

    #[test]
    fn rfc3339_dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_796_718_313), "2026-12-08T08:25:13Z");
    }

    #[test]
    fn peer_id_matches_libp2p() {
        let id = Identity::generate();
        let kp = libp2p::identity::Keypair::ed25519_from_bytes(id.seed()).unwrap();
        assert_eq!(
            libp2p_peer_id_bytes(&id.peer_id()).to_vec(),
            kp.public().to_peer_id().to_bytes()
        );
    }

    #[test]
    fn roundtrip_and_signature() {
        let id = Identity::generate();
        let now = now_secs();
        let parsed = PeerRecord {
            peer: id.peer_id(),
            seq: 9,
            expires_at: now + 600,
            name: Some("x".into()),
            handle: None,
            addresses: vec![Address::new("quic://192.0.2.1:4433").unwrap()],
        };
        let rec = parsed.clone().sign(&id).unwrap();
        let me = Disguise::new(&id, weeks(now).next().unwrap()).unwrap();
        let raw = encode(&id, &me, &rec, &parsed).unwrap();
        let decode = |now, peer: &PeerId| decode(&raw, now, peer, &me.hidden);
        assert_eq!(decode(now, &id.peer_id()).unwrap(), rec);
        assert!(decode(now, &Identity::generate().peer_id()).is_err());
        assert!(decode(now + 601 + CLOCK_SLACK_SECS, &id.peer_id()).is_err());

        // The V2 signature verifies against the key libp2p derives from the
        // record key, as DHT nodes check it.
        let data = pb_field(&raw, 9).unwrap();
        let sig = pb_field(&raw, 8).unwrap();
        let mut msg = b"ipns-signature:".to_vec();
        msg.extend_from_slice(data);
        let pk = libp2p::identity::PublicKey::try_decode_protobuf(
            &libp2p_peer_id_bytes(&me.hidden.name)[2..],
        )
        .unwrap();
        assert!(pk.verify(&msg, sig));
        assert_eq!(data[0], 0xa5);
    }
}
