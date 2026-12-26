//! What goes over the network and into signatures stays as it is: installed
//! versions have to understand newer ones. After a change that is meant to
//! be there: `BLESS=1 cargo test -p fileshare-rendezvous --test wire`

use fileshare_core::{
    discovery::PeerRecord,
    manifest::{chunk_hash, root, FileEntry, Manifest, TransferId},
    wire::{ChunkRange, Control, ErrorCode, Msg, OfferReply, Role},
    Identity, PROTOCOL_VERSION,
};
use fileshare_rendezvous::proto::auth_signing_input;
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
    let auth_sig = alice.sign(&auth_signing_input(&nonce, host));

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

    let chunk_size = 4096u32;
    let file_data: Vec<u8> = (0..5000u32).map(|i| ((i * 37) % 256) as u8).collect();
    let h0 = chunk_hash(&file_data[..4096]);
    let h1 = chunk_hash(&file_data[4096..]);
    let root_of = |size: usize, list: &[_]| root(PROTOCOL_VERSION, chunk_size, size as u64, list);
    let root0 = root_of(file_data.len(), &[(4096, h0), (904, h1)]);
    let root1 = root_of(0, &[]);

    let manifest = Manifest {
        version: PROTOCOL_VERSION,
        transfer_id: TransferId([0x44; 16]),
        sender: alice.peer_id(),
        recipient: Some(bob.peer_id()),
        created_at: 1_700_000_000,
        chunk_size,
        files: vec![
            FileEntry {
                path: "folder/hello.bin".into(),
                size: file_data.len() as u64,
                root: root0,
                mode: Some(0o644),
                mtime: Some(1_700_000_000),
                mime: Some("application/octet-stream".into()),
            },
            FileEntry {
                path: "empty.txt".into(),
                size: 0,
                root: root1,
                mode: None,
                mtime: None,
                mime: Some("text/plain".into()),
            },
        ],
        message: Some("golden test bundle".into()),
        part: None,
        share: None,
    };
    let signed_manifest = manifest.sign(&alice).unwrap();
    let manifest_digest = signed_manifest.digest();

    let tid = manifest.transfer_id;
    let msgs = vec![
        (
            "Hello",
            Msg::Hello {
                version: 2,
                agent: "fileshare/0.2.0".into(),
                features: vec!["resume".into(), "pause".into()],
            },
        ),
        (
            "Offer",
            Msg::Offer {
                manifest: signed_manifest.clone(),
            },
        ),
        (
            "OfferReplyAccept",
            Msg::OfferReply {
                id: tid,
                reply: OfferReply::Accept { files: vec![0, 1] },
            },
        ),
        (
            "OfferReplyReject",
            Msg::OfferReply {
                id: tid,
                reply: OfferReply::Reject {
                    reason: "no thanks".into(),
                },
            },
        ),
        (
            "OfferReplyPending",
            Msg::OfferReply {
                id: tid,
                reply: OfferReply::Pending,
            },
        ),
        (
            "GetHashes",
            Msg::GetHashes {
                id: tid,
                file: 0,
                start: 0,
                count: 16,
            },
        ),
        (
            "Hashes",
            Msg::Hashes {
                id: tid,
                file: 0,
                start: 0,
                hashes: vec![h0, h1],
            },
        ),
        (
            "Request",
            Msg::Request {
                id: tid,
                file: 0,
                ranges: vec![
                    ChunkRange { start: 0, count: 2 },
                    ChunkRange { start: 5, count: 1 },
                ],
            },
        ),
        (
            "Chunk",
            Msg::Chunk {
                id: tid,
                file: 0,
                index: 1,
                data: file_data[4096..].to_vec(),
            },
        ),
        (
            "ControlPause",
            Msg::Control {
                id: tid,
                control: Control::Pause,
            },
        ),
        (
            "ControlResume",
            Msg::Control {
                id: tid,
                control: Control::Resume,
            },
        ),
        (
            "ControlCancel",
            Msg::Control {
                id: tid,
                control: Control::Cancel {
                    reason: "aborted".into(),
                },
            },
        ),
        (
            "Resume",
            Msg::Resume {
                id: tid,
                role: Role::Receiver,
                manifest_digest,
                paused: false,
            },
        ),
        ("Done", Msg::Done { id: tid }),
        (
            "ErrorSourceChanged",
            Msg::Error {
                id: Some(tid),
                code: ErrorCode::SourceChanged,
                message: "modified".into(),
            },
        ),
        (
            "ErrorGlobal",
            Msg::Error {
                id: None,
                code: ErrorCode::Internal,
                message: "oops".into(),
            },
        ),
        ("Ping", Msg::Ping { n: 42 }),
        ("Pong", Msg::Pong { n: 42 }),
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
        "manifest": {
            "chunkHashes": [hex::encode(h0), hex::encode(h1)],
            "fileRoot": hex::encode(root0),
            "emptyRoot": hex::encode(root1),
            "signedBytes": hex::encode(&signed_manifest.bytes),
            "signedSig": hex::encode(&signed_manifest.sig),
            "digest": hex::encode(manifest_digest),
        },
        "messages": encoded_msgs,
    })
}
