use fileshare_core::{
    crypto::noise,
    discovery::{PeerRecord, SignedPeerRecord},
    manifest::{chunk_hash, root, FileEntry, Manifest, TransferId, DEFAULT_CHUNK_SIZE},
    transport::Address,
    wire::{ChunkRange, Control, ErrorCode, Msg, OfferReply, Role},
    Identity, PROTOCOL_VERSION,
};
use fileshare_nat::stun::codec::{
    Builder, Class, Integrity, BINDING, CHANGE_REQUEST, XOR_MAPPED_ADDRESS,
};
use fileshare_rendezvous::proto::{
    encode_relay_frame, B64Bytes, ClientMsg, Limits, ServerMsg,
};
use std::{fs, path::Path};

fn write_seed(dir: &Path, name: &str, bytes: &[u8]) {
    fs::create_dir_all(dir).expect("create corpus dir");
    fs::write(dir.join(name), bytes).expect("write seed");
}

fn main() {
    let corpus_root = Path::new("corpus");
    let sender = Identity::from_seed([0x11; 32]);
    let recipient = Identity::from_seed([0x22; 32]);

    // 1. SignedManifest & Manifest seeds
    let manifest = Manifest {
        version: PROTOCOL_VERSION,
        transfer_id: TransferId([0xaa; 16]),
        sender: sender.peer_id(),
        recipient: Some(recipient.peer_id()),
        created_at: 1_700_000_000,
        chunk_size: DEFAULT_CHUNK_SIZE,
        files: vec![
            FileEntry {
                path: "docs/readme.txt".into(),
                size: 11,
                root: root(PROTOCOL_VERSION, DEFAULT_CHUNK_SIZE, 11, &[(11, chunk_hash(b"hello world"))]),
                mode: Some(0o644),
                mtime: Some(1_700_000_000),
                mime: Some("text/plain".into()),
            },
            FileEntry {
                path: "empty.bin".into(),
                size: 0,
                root: root(PROTOCOL_VERSION, DEFAULT_CHUNK_SIZE, 0, &[]),
                mode: None,
                mtime: None,
                mime: None,
            },
        ],
        message: Some("seed transfer".into()),
    };
    let signed_manifest = manifest.sign(&sender).expect("sign manifest");
    write_seed(
        &corpus_root.join("manifest_verify"),
        "signed_manifest.bin",
        &postcard::to_stdvec(&signed_manifest).unwrap(),
    );
    write_seed(
        &corpus_root.join("manifest_verify"),
        "raw_manifest.bin",
        &signed_manifest.bytes,
    );

    // 2. wire::Msg seeds
    let wire_msgs = vec![
        (
            "hello.bin",
            Msg::Hello {
                version: PROTOCOL_VERSION,
                agent: "fileshare/0.2.0".into(),
                features: vec!["resume".into(), "pause".into()],
            },
        ),
        (
            "offer.bin",
            Msg::Offer {
                manifest: signed_manifest.clone(),
            },
        ),
        (
            "offer_accept.bin",
            Msg::OfferReply {
                id: TransferId([0xaa; 16]),
                reply: OfferReply::Accept { files: vec![0, 1] },
            },
        ),
        (
            "offer_reject.bin",
            Msg::OfferReply {
                id: TransferId([0xaa; 16]),
                reply: OfferReply::Reject {
                    reason: "declined".into(),
                },
            },
        ),
        (
            "offer_pending.bin",
            Msg::OfferReply {
                id: TransferId([0xaa; 16]),
                reply: OfferReply::Pending,
            },
        ),
        (
            "get_hashes.bin",
            Msg::GetHashes {
                id: TransferId([0xaa; 16]),
                file: 0,
                start: 0,
                count: 16,
            },
        ),
        (
            "hashes.bin",
            Msg::Hashes {
                id: TransferId([0xaa; 16]),
                file: 0,
                start: 0,
                hashes: vec![chunk_hash(b"hello world")],
            },
        ),
        (
            "request.bin",
            Msg::Request {
                id: TransferId([0xaa; 16]),
                file: 0,
                ranges: vec![ChunkRange { start: 0, count: 4 }],
            },
        ),
        (
            "chunk.bin",
            Msg::Chunk {
                id: TransferId([0xaa; 16]),
                file: 0,
                index: 0,
                data: b"hello world".to_vec(),
            },
        ),
        (
            "control_pause.bin",
            Msg::Control {
                id: TransferId([0xaa; 16]),
                control: Control::Pause,
            },
        ),
        (
            "control_resume.bin",
            Msg::Control {
                id: TransferId([0xaa; 16]),
                control: Control::Resume,
            },
        ),
        (
            "control_cancel.bin",
            Msg::Control {
                id: TransferId([0xaa; 16]),
                control: Control::Cancel {
                    reason: "cancelled".into(),
                },
            },
        ),
        (
            "resume.bin",
            Msg::Resume {
                id: TransferId([0xaa; 16]),
                role: Role::Receiver,
                manifest_digest: signed_manifest.digest(),
                paused: false,
            },
        ),
        ("done.bin", Msg::Done { id: TransferId([0xaa; 16]) }),
        (
            "error.bin",
            Msg::Error {
                id: Some(TransferId([0xaa; 16])),
                code: ErrorCode::SourceChanged,
                message: "changed".into(),
            },
        ),
        ("ping.bin", Msg::Ping { n: 42 }),
        ("pong.bin", Msg::Pong { n: 42 }),
    ];
    for (name, msg) in wire_msgs {
        write_seed(
            &corpus_root.join("wire_msg"),
            name,
            &msg.encode().expect("encode Msg"),
        );
    }

    // 3. SignedPeerRecord seeds
    let record = PeerRecord {
        peer: sender.peer_id(),
        seq: 1_700_000_000_000,
        expires_at: u64::MAX,
        name: Some("Alice".into()),
        handle: Some("alice@fileshare.example".into()),
        addresses: vec![
            Address::new("quic://127.0.0.1:4433").unwrap(),
            Address::new(&format!("relay+wss://relay.example/{}", sender.peer_id())).unwrap(),
        ],
    };
    let signed_record: SignedPeerRecord = record.sign(&sender).expect("sign peer record");
    write_seed(
        &corpus_root.join("peer_record_verify"),
        "signed_record.bin",
        &postcard::to_stdvec(&signed_record).unwrap(),
    );
    let mut raw_pair = signed_record.sig.clone();
    raw_pair.extend_from_slice(&signed_record.bytes);
    write_seed(&corpus_root.join("peer_record_verify"), "raw_sig_bytes.bin", &raw_pair);

    // 4. crypto Preamble seeds (exact wire encoding from crypto::connect)
    let encode_preamble = |suites: &[&str], pake: bool, nameplate: &str| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"FSV2");
        out.push(suites.len() as u8);
        for s in suites {
            let b = s.as_bytes();
            out.push(b.len() as u8);
            out.extend_from_slice(b);
        }
        out.push(pake as u8);
        let nb = nameplate.as_bytes();
        out.push(nb.len() as u8);
        out.extend_from_slice(nb);
        out
    };
    write_seed(
        &corpus_root.join("crypto_preamble"),
        "dual_no_pake.bin",
        &encode_preamble(&[noise::SUITE_CHACHA, noise::SUITE_AESGCM], false, ""),
    );
    write_seed(
        &corpus_root.join("crypto_preamble"),
        "chacha_pake.bin",
        &encode_preamble(&[noise::SUITE_CHACHA], true, "4721"),
    );
    write_seed(
        &corpus_root.join("crypto_preamble"),
        "pake_code_str.txt",
        b"4721-violet-otter-tango",
    );

    // 5. Rendezvous proto JSON & binary relay frame seeds
    let rdv_dir = corpus_root.join("rendezvous_proto");
    write_seed(
        &rdv_dir,
        "relay_frame.bin",
        &encode_relay_frame(0x0000_0001, b"FSV2\x01...").unwrap(),
    );
    let client_msgs = [
        (
            "client_auth.json",
            ClientMsg::Auth {
                peer: sender.peer_id(),
                sig: B64Bytes(vec![0x55; 64]),
                passes: Vec::new(),
            },
        ),
        (
            "client_publish.json",
            ClientMsg::Publish {
                record: B64Bytes(postcard::to_stdvec(&signed_record).unwrap()),
            },
        ),
        (
            "client_claim.json",
            ClientMsg::ClaimNameplate {
                id: 8,
                nameplate: Some("482913".into()),
            },
        ),
        (
            "client_signal.json",
            ClientMsg::Signal {
                to: recipient.peer_id(),
                data: serde_json::json!({"kind": "ice", "cand": "1.2.3.4:5678"}),
            },
        ),
        (
            "client_relay_open.json",
            ClientMsg::RelayOpen {
                to: recipient.peer_id(),
                chan: 1,
            },
        ),
    ];
    for (name, msg) in client_msgs {
        write_seed(&rdv_dir, name, msg.encode_json().unwrap().as_bytes());
    }
    let server_msgs = [
        (
            "server_challenge.json",
            ServerMsg::Challenge {
                nonce: B64Bytes(vec![0x77; 32]),
                server: sender.peer_id(),
                limits: Limits::default(),
            },
        ),
        (
            "server_records.json",
            ServerMsg::Records {
                id: 7,
                records: vec![B64Bytes(postcard::to_stdvec(&signed_record).unwrap())],
            },
        ),
        (
            "server_relay_incoming.json",
            ServerMsg::RelayIncoming {
                from: sender.peer_id(),
                chan: 2,
            },
        ),
    ];
    for (name, msg) in server_msgs {
        write_seed(&rdv_dir, name, msg.encode_json().unwrap().as_bytes());
    }

    // 6. STUN codec seeds
    let stun_dir = corpus_root.join("stun_codec");
    let tid = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut b_req = Builder::new(Class::Request, BINDING, tid).unwrap();
    b_req.number(CHANGE_REQUEST, 0).unwrap();
    write_seed(&stun_dir, "binding_req.bin", &b_req.finish(true).unwrap());

    let mut b_ok = Builder::new(Class::Success, BINDING, tid).unwrap();
    b_ok.address(XOR_MAPPED_ADDRESS, "198.51.100.42:54321".parse().unwrap())
        .unwrap();
    b_ok.sign(Integrity::Sha256, b"fileshare-fuzz-key").unwrap();
    write_seed(&stun_dir, "binding_ok_sha256.bin", &b_ok.finish(true).unwrap());

    let mut b_err = Builder::new(Class::Error, BINDING, tid).unwrap();
    b_err.error(420, "Unknown Attribute").unwrap();
    b_err.sign(Integrity::Sha1, b"fileshare-fuzz-key").unwrap();
    write_seed(&stun_dir, "binding_err_sha1.bin", &b_err.finish(false).unwrap());

    let mut b_v6 = Builder::new(Class::Success, BINDING, tid).unwrap();
    b_v6.address(XOR_MAPPED_ADDRESS, "[2001:db8::1]:3478".parse().unwrap())
        .unwrap();
    write_seed(&stun_dir, "binding_ok_v6.bin", &b_v6.finish(true).unwrap());

    println!("Generated real seed corpora under fuzz/corpus/");
}
