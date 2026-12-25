//! What a device says of itself, on every way there is to another one.
#![cfg(all(
    feature = "lan",
    feature = "mainline",
    feature = "kad",
    feature = "nostr"
))]

use fileshare_core::{
    discovery::{PeerRecord, SignedPeerRecord},
    store::now_secs,
    transport::Address,
    Error, Identity, Result,
};
use fileshare_discovery::{ipns, lan, mainline, nostr};

type To = Box<dyn Fn(&SignedPeerRecord) -> Result<Vec<u8>>>;
type From = Box<dyn Fn(&[u8]) -> Result<SignedPeerRecord>>;

fn ways(id: &Identity, now: u64) -> Vec<(&'static str, To, From)> {
    let me = id.peer_id();
    let signer = || id.clone();
    let (torrent, ipfs, nostr) = (signer(), signer(), signer());
    vec![
        (
            "beacon",
            Box::new(|r| {
                let record = r.clone();
                lan::encode_beacon(&lan::LanBeaconMsg::Announce { record })
            }),
            Box::new(move |b| match lan::decode_beacon(b, now)? {
                lan::DecodedBeacon::Announce { signed, .. } => Ok(signed),
                _ => Err(Error::malformed("something else")),
            }),
        ),
        (
            "mDNS",
            Box::new(|r| {
                let pairs = lan::encode_txt_pairs(r, Some("482913"))?;
                let lines = pairs.iter().map(|(k, v)| format!("{k}={v}\n"));
                Ok(lines.collect::<String>().into_bytes())
            }),
            Box::new(move |b| {
                let text = std::str::from_utf8(b).map_err(|_| Error::malformed("not text"))?;
                let pairs = text.lines().filter_map(|l| l.split_once('='));
                lan::decode_txt_pairs(pairs, now).map(|(signed, ..)| signed)
            }),
        ),
        (
            "BitTorrent",
            Box::new(move |r| mainline::compact_record_for_bep44(r, Some(&torrent))),
            Box::new(move |b| {
                let signed: SignedPeerRecord = postcard::from_bytes(b)?;
                signed.verify(now).map(|_| signed)
            }),
        ),
        (
            "IPFS",
            Box::new(move |r| ipns::encode(&ipfs, r, &r.verify(now)?)),
            Box::new(move |b| ipns::decode(b, now, &me)),
        ),
        (
            "Nostr",
            Box::new(move |r| {
                let event = nostr::build_peer_event(&nostr, r, 34250, now)?;
                Ok(serde_json::to_vec(&event).unwrap())
            }),
            Box::new(move |b| {
                let event = serde_json::from_slice(b).map_err(|_| Error::malformed("no event"))?;
                nostr::verify_and_extract_record(&event, Some(&me), 34250, now).map(|(r, _)| r)
            }),
        ),
    ]
}

/// With this many direct addresses, longer by so much, as far as there's room,
/// and one that works from anywhere.
fn record(id: &Identity, now: u64, direct: usize, longer: usize) -> SignedPeerRecord {
    let relay = format!("relay+wss://relay.example.org:7480/{}", id.peer_id());
    let longer = "x".repeat(longer);
    let direct =
        (0..direct).map(|i| format!("tcp://[2001:db8:1234:5678:9abc::{i:x}]:53317{longer}"));
    let addresses = direct.chain([relay]).map(|a| Address::new(a).unwrap());
    let record = PeerRecord {
        peer: id.peer_id(),
        seq: 7,
        expires_at: now + 600,
        name: Some("A".into()),
        handle: None,
        addresses: addresses.collect(),
    };
    record.sign_fitting(id, |all| Ok(all.clone())).unwrap()
}

/// Every way carries all of it if there is room, and if not, the address that
/// works from anywhere.
#[test]
fn every_way_carries_every_record() {
    let id = Identity::generate();
    let now = now_secs();
    for (way, to, from) in ways(&id, now) {
        for (direct, longer) in [(0, 0), (1, 0), (10, 0), (25, 0), (40, 0), (63, 0), (63, 99)] {
            let record = record(&id, now, direct, longer);
            let whole = record.verify(now).unwrap();
            let sent = to(&record).unwrap_or_else(|e| panic!("{way} {direct} {longer}: {e}"));
            let got = from(&sent).unwrap().verify(now).unwrap();
            assert_eq!((got.peer, got.seq), (whole.peer, whole.seq), "{way}");
            let relay = |a: &Address| a.scheme().starts_with("relay");
            assert!(got.addresses.iter().any(relay), "{way} {direct}");
            let ours = |a: &Address| whole.addresses.contains(a);
            assert!(got.addresses.iter().all(ours), "{way}");
            let room = !matches!(way, "BitTorrent" | "IPFS") || direct <= 10;
            assert!(!room || got == whole, "{way} {direct}");
        }
    }
}

/// Whatever is changed on the way, each single bit, or cut off: what arrives
/// is what the device signed, or nothing.
#[test]
fn nothing_changed_on_the_way_is_taken() {
    let id = Identity::generate();
    let now = now_secs();
    let record = record(&id, now, 1, 0);
    for (way, to, from) in ways(&id, now) {
        let sent = to(&record).unwrap();
        assert_eq!(from(&sent).unwrap(), record, "{way}");
        for at in 0..sent.len() {
            let changed = (0..8).map(|bit| {
                let mut sent = sent.clone();
                sent[at] ^= 1 << bit;
                sent
            });
            for changed in changed.chain([sent[..at].to_vec()]) {
                if let Ok(got) = from(&changed) {
                    assert_eq!(got, record, "{way} {at}");
                }
            }
        }
    }
}
