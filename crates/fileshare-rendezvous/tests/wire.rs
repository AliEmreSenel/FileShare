//! What goes over the network and into signatures stays as it is: installed
//! versions have to understand newer ones. After a change that is meant to
//! be there: `BLESS=1 cargo test -p fileshare-rendezvous --test wire`

use fileshare_core::{
    discovery::PeerRecord,
    engine::rules::{End, Said, Says, Waits, Wanted},
    manifest::{chunk_hash, Share, TransferId},
    wire::{Msg, Not, Region, Sharing, Why},
    Identity, Purpose,
};
use serde_json::{json, Value};

#[test]
fn the_wire_format_stays() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/wire.json");
    let now = serde_json::to_string_pretty(&wire()).unwrap() + "\n";
    if std::env::var_os("BLESS").is_some() {
        std::fs::write(path, &now).unwrap();
    }
    assert_eq!(now, std::fs::read_to_string(path).unwrap());
}

fn wire() -> Value {
    let seed_a = [0x11u8; 32];
    let seed_b = [0x22u8; 32];
    let alice = Identity::from_seed(seed_a);
    let bob = Identity::from_seed(seed_b);

    let nonce = [0x33u8; 32];
    let host = "fileshare.example.com:8443";
    let auth_sig = alice.sign(Purpose::LoginByName, &[&nonce, host.as_bytes()]);

    let peer_record = PeerRecord {
        peer: alice.peer_id(),
        seq: 1_700_000_000_123,
        expires_at: 4_102_444_800,
        name: Some("Alice Workstation".into()),
        handle: None,
        addresses: vec![
            fileshare_core::transport::Address::new(format!("webrtc://{host}/{}", alice.peer_id()))
                .unwrap(),
            fileshare_core::transport::Address::new(format!(
                "relay+wss://{host}/{}",
                alice.peer_id()
            ))
            .unwrap(),
        ],
    };
    let signed_record = peer_record.sign(&alice).unwrap();
    let signed_record_wire = postcard::to_stdvec(&signed_record).unwrap();

    let id = TransferId([0x44; 16]);
    let data: Vec<u8> = (0..904u32).map(|i| ((i * 37) % 256) as u8).collect();
    let hash = chunk_hash(&data);
    let of = Region {
        files: 0..2,
        bytes: 0..5000,
    };
    let said = Said {
        n: 3,
        says: Says::Takes,
        waits: Waits::PAUSED,
        wanted: Wanted {
            files: 2,
            bytes: 5000,
            without: 1,
        },
    };
    let not = vec![Not {
        files: 1..2,
        why: Why::Changed,
        said: 2,
    }];
    let shares = |what| Msg::Shares { id, what };
    let msgs = vec![
        (
            "Hello",
            Msg::Hello {
                version: 5,
                agent: "fileshare/0.3.0".into(),
                features: vec!["pack:zstd=1".into()],
                oldest: 5,
            },
        ),
        ("Ping", Msg::Ping { n: 42 }),
        ("Pong", Msg::Pong { n: 42 }),
        (
            "Profile",
            Msg::Profile {
                name: Some("Alice".into()),
            },
        ),
        ("Signal", Msg::Signal { data: b"{}".into() }),
        (
            "Offer",
            Msg::Offer {
                id,
                said,
                note: Some("golden test bundle".into()),
                share: Some(Share {
                    id: TransferId([0x55; 16]),
                    with: vec![alice.peer_id(), bob.peer_id()],
                }),
                pages: 2,
                page: data.clone(),
            },
        ),
        ("Say", Msg::Say { id, said, heard: 7 }),
        (
            "Over",
            Msg::Over {
                id,
                how: Some(End::Declined),
            },
        ),
        ("GetList", Msg::GetList { id, page: 1 }),
        (
            "List",
            Msg::List {
                id,
                page: 1,
                data: data.clone(),
            },
        ),
        ("GetCuts", Msg::GetCuts { id, of: of.clone() }),
        (
            "Cuts",
            Msg::Cuts {
                id,
                of,
                cuts: vec![(904, hash)],
                not: not.clone(),
            },
        ),
        (
            "Get",
            Msg::Get {
                id,
                what: vec![(0, 904), (4096, 904)],
            },
        ),
        (
            "Pieces",
            Msg::Pieces {
                id,
                what: vec![(0, 904)],
                by: vec!["zstd".into()],
                data,
            },
        ),
        (
            "Without",
            Msg::Without {
                id,
                what: vec![(4096, 904)],
                not,
            },
        ),
        (
            "Got",
            Msg::Got {
                id,
                files: 1,
                bytes: 904,
                new: vec![0..904, 4096..5000],
            },
        ),
        (
            "SharesTurn",
            shares(Sharing::Turn {
                nth: 1,
                of: 3,
                near: vec![bob.peer_id()],
            }),
        ),
        ("SharesHere", shares(Sharing::Here { new: true })),
        (
            "SharesHas",
            shares(Sharing::Has {
                ranges: vec![0..904, 4096..5000],
            }),
        ),
        (
            "SharesAsked",
            shares(Sharing::Asked {
                ranges: vec![904..4096, 5000..6000],
            }),
        ),
        ("SharesGone", shares(Sharing::Gone)),
        ("Waiting", Msg::Waiting { files: 3 }),
    ];

    let encoded_msgs: serde_json::Map<String, Value> = msgs
        .into_iter()
        .map(|(name, msg)| (name.to_string(), json!(hex::encode(msg.encode().unwrap()))))
        .collect();

    json!({
        "identity": {
            "peerIdA": alice.peer_id().to_string(),
            "pubA": hex::encode(alice.peer_id().as_bytes()),
            "fingerprintA": alice.peer_id().fingerprint(),
            "peerIdB": bob.peer_id().to_string(),
            "pubB": hex::encode(bob.peer_id().as_bytes()),
            "sasAB": fileshare_core::PeerId::sas(&alice.peer_id(), &bob.peer_id()),
        },
        "rendezvousAuth": {
            "sig": hex::encode(auth_sig),
        },
        "peerRecord": {
            "signedWire": hex::encode(&signed_record_wire),
        },
        "messages": encoded_msgs,
    })
}
