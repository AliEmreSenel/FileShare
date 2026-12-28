//! What a device says of itself, on every way there is to another one that knows
//! it.
#![cfg(all(
    feature = "lan",
    feature = "mainline",
    feature = "kad",
    feature = "nostr"
))]

use fileshare_core::{
    discovery::{PeerRecord, SignedPeerRecord},
    hidden::{weeks, Circle, Disguise},
    store::now_secs,
    transport::Address,
    Error, Identity, Result,
};
use fileshare_discovery::{ipns, lan, mainline, nostr};
use std::sync::Arc;

type To = Box<dyn Fn(&SignedPeerRecord) -> Result<Vec<u8>>>;
type From = Box<dyn Fn(&[u8]) -> Result<SignedPeerRecord>>;

fn ways(id: &Identity, now: u64) -> Vec<(&'static str, To, From)> {
    let me = id.peer_id();
    let signer = || id.clone();
    let (torrent, ipfs) = (signer(), signer());
    let hidden = Arc::new(Disguise::new(id, weeks(now).next().unwrap()).unwrap());
    let (ipfs_as, by_ipfs) = (hidden.clone(), hidden.clone());
    let (nostr_as, by_nostr) = (hidden.clone(), hidden);
    let circle = Arc::new(Circle::default());
    circle.seek(me);
    let (beacon, heard) = (circle.clone(), circle.clone());
    let (mdns, read) = (circle.clone(), circle);
    vec![
        (
            "beacon",
            Box::new(move |r| {
                let said = beacon.say(r, &me)?;
                lan::encode_beacon(&lan::LanBeaconMsg::Announce(said))
            }),
            Box::new(move |b| match lan::decode_beacon(b, &heard, &me)? {
                lan::DecodedBeacon::Announce { signed, .. } => Ok(signed),
                _ => Err(Error::malformed("something else")),
            }),
        ),
        (
            "mDNS",
            Box::new(move |r| {
                let pairs = lan::encode_txt_pairs(&mdns.say(r, &me)?, Some("482913"))?;
                let lines = pairs.iter().map(|(k, v)| format!("{k}={v}\n"));
                Ok(lines.collect::<String>().into_bytes())
            }),
            Box::new(move |b| {
                let text = std::str::from_utf8(b).map_err(|_| Error::malformed("not text"))?;
                let pairs = text.lines().filter_map(|l| l.split_once('='));
                let heard = read.hear(lan::decode_txt_pairs(pairs)?.0);
                let nobody = || Error::malformed("from nobody");
                heard.map(|(signed, _)| signed).ok_or_else(nobody)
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
            Box::new(move |r| ipns::encode(&ipfs, &ipfs_as, r, &r.verify(now)?)),
            Box::new(move |b| ipns::decode(b, now, &me, &by_ipfs.hidden)),
        ),
        (
            "Nostr",
            Box::new(move |r| {
                let event = nostr::build_peer_event(&nostr_as, r, 34250, now)?;
                Ok(serde_json::to_vec(&event).unwrap())
            }),
            Box::new(move |b| {
                let event = serde_json::from_slice(b).map_err(|_| Error::malformed("no event"))?;
                let from = (&me, &by_nostr.hidden);
                nostr::verify_and_extract_record(&event, from, 34250, now).map(|(r, _)| r)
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
            let id = id.peer_id();
            let says = |what: &[u8]| sent.windows(what.len()).any(|part| part == what);
            // That one is encrypted later.
            let hides = !says(&id.0) && !says(id.to_string().as_bytes());
            assert!(hides || way == "BitTorrent", "{way}");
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
