use fileshare_core::{
    discovery::PeerRecord,
    manifest::{chunk_hash, file_root, FileEntry, Manifest, TransferId, DEFAULT_CHUNK_SIZE},
    wire::{ChunkRange, Control, ErrorCode, Msg, OfferReply, Role},
    Identity, PROTOCOL_VERSION,
};
use fileshare_rendezvous::proto::auth_signing_input;
use serde_json::{json, Value};
use snow::Builder;

const IDENTITY_CONTEXT: &[u8] = b"fileshare v2 noise identity\0";
const CONFIRM: &[u8] = b"fileshare v2 confirm";
const MAX_NOISE: usize = 65535;
const MAX_RECORD_PLAIN: usize = MAX_NOISE - 16 - 1;

fn identity_payload(me: &Identity, static_pub: &[u8], transcript: &[u8]) -> Vec<u8> {
    let mut msg = IDENTITY_CONTEXT.to_vec();
    msg.extend_from_slice(static_pub);
    msg.extend_from_slice(transcript);
    let sig = me.sign(&msg);
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(me.peer_id().as_bytes());
    out.extend_from_slice(&sig);
    out
}

fn frame_and_encrypt(
    ts: &snow::StatelessTransportState,
    nonce: &mut u64,
    plain_msg: &[u8],
) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    let mut pieces = plain_msg.chunks(MAX_RECORD_PLAIN).peekable();
    let mut buf = vec![0u8; MAX_NOISE];
    let mut plain = Vec::with_capacity(MAX_RECORD_PLAIN + 1);
    let mut first = true;
    while first || pieces.peek().is_some() {
        first = false;
        let piece = pieces.next().unwrap_or(&[]);
        plain.clear();
        plain.push(pieces.peek().is_some() as u8);
        plain.extend_from_slice(piece);
        let n = ts.write_message(*nonce, &plain, &mut buf).unwrap();
        *nonce += 1;
        records.push(buf[..n].to_vec());
    }
    records
}

fn generate_noise_vector(
    pattern: &str,
    psk: Option<[u8; 32]>,
    alice: &Identity,
    bob: &Identity,
) -> Value {
    let params: snow::params::NoiseParams = pattern.parse().unwrap();
    let helper = Builder::new(params.clone());
    let alice_s = helper.generate_keypair().unwrap();
    let alice_e = helper.generate_keypair().unwrap();
    let bob_s = helper.generate_keypair().unwrap();
    let bob_e = helper.generate_keypair().unwrap();

    let mut ib = Builder::new(params.clone())
        .local_private_key(&alice_s.private)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&alice_e.private);
    let mut rb = Builder::new(params)
        .local_private_key(&bob_s.private)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&bob_e.private);
    if let Some(ref k) = psk {
        ib = ib.psk(3, k).unwrap();
        rb = rb.psk(3, k).unwrap();
    }
    let mut hi = ib.build_initiator().unwrap();
    let mut hr = rb.build_responder().unwrap();

    let mut buf = vec![0u8; MAX_NOISE];
    let mut pl = vec![0u8; MAX_NOISE];

    // msg1: -> e
    let n1 = hi.write_message(&[], &mut buf).unwrap();
    let msg1 = buf[..n1].to_vec();
    hr.read_message(&msg1, &mut pl).unwrap();

    // msg2: <- e, ee, s, es + responder identity
    let bob_transcript = hr.get_handshake_hash().to_vec();
    let bob_id_payload = identity_payload(bob, &bob_s.public, &bob_transcript);
    let n2 = hr.write_message(&bob_id_payload, &mut buf).unwrap();
    let msg2 = buf[..n2].to_vec();
    let alice_verify_transcript = hi.get_handshake_hash().to_vec();
    let k2 = hi.read_message(&msg2, &mut pl).unwrap();
    assert_eq!(alice_verify_transcript, bob_transcript);
    assert_eq!(&pl[..k2], bob_id_payload.as_slice());

    // msg3: -> s, se (+ psk) + initiator identity
    let alice_transcript = hi.get_handshake_hash().to_vec();
    let alice_id_payload = identity_payload(alice, &alice_s.public, &alice_transcript);
    let n3 = hi.write_message(&alice_id_payload, &mut buf).unwrap();
    let msg3 = buf[..n3].to_vec();
    let bob_verify_transcript = hr.get_handshake_hash().to_vec();
    let k3 = hr.read_message(&msg3, &mut pl).unwrap();
    assert_eq!(bob_verify_transcript, alice_transcript);
    assert_eq!(&pl[..k3], alice_id_payload.as_slice());

    let handshake_hash = hi.get_handshake_hash().to_vec();
    assert_eq!(handshake_hash, hr.get_handshake_hash());

    let ti = hi.into_stateless_transport_mode().unwrap();
    let tr = hr.into_stateless_transport_mode().unwrap();

    // Key confirmation (responder -> initiator at nonce 0)
    let nc = tr.write_message(0, CONFIRM, &mut buf).unwrap();
    let confirm = buf[..nc].to_vec();

    // Transport frames:
    // Alice -> Bob (initiator tx starts at nonce 0)
    let mut tx_i = 0u64;
    let small_plain = b"hello fileshare v2".to_vec();
    let big_plain: Vec<u8> = (0..66_000u32).map(|i| (i % 251) as u8).collect();
    let alice_small_records = frame_and_encrypt(&ti, &mut tx_i, &small_plain);
    let alice_big_records = frame_and_encrypt(&ti, &mut tx_i, &big_plain);

    // Bob -> Alice (responder tx starts at nonce 1 after key confirm)
    let mut tx_r = 1u64;
    let reply_plain = b"acknowledged".to_vec();
    let bob_reply_records = frame_and_encrypt(&tr, &mut tx_r, &reply_plain);

    json!({
        "pattern": pattern,
        "psk": psk.map(hex::encode),
        "aliceStaticPriv": hex::encode(&alice_s.private),
        "aliceStaticPub": hex::encode(&alice_s.public),
        "aliceEphPriv": hex::encode(&alice_e.private),
        "aliceEphPub": hex::encode(&alice_e.public),
        "bobStaticPriv": hex::encode(&bob_s.private),
        "bobStaticPub": hex::encode(&bob_s.public),
        "bobEphPriv": hex::encode(&bob_e.private),
        "bobEphPub": hex::encode(&bob_e.public),
        "msg1": hex::encode(&msg1),
        "msg2": hex::encode(&msg2),
        "msg3": hex::encode(&msg3),
        "handshakeHash": hex::encode(&handshake_hash),
        "confirm": hex::encode(&confirm),
        "aliceSmallPlain": hex::encode(&small_plain),
        "aliceSmallRecords": alice_small_records.iter().map(hex::encode).collect::<Vec<_>>(),
        "aliceBigPlain": hex::encode(&big_plain),
        "aliceBigRecords": alice_big_records.iter().map(hex::encode).collect::<Vec<_>>(),
        "bobReplyPlain": hex::encode(&reply_plain),
        "bobReplyRecords": bob_reply_records.iter().map(hex::encode).collect::<Vec<_>>(),
    })
}

fn main() {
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
    let root0 = file_root(chunk_size, file_data.len() as u64, &[h0, h1]);
    let root1 = file_root(chunk_size, 0, &[]);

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

    let noise_xx = generate_noise_vector("Noise_XX_25519_AESGCM_SHA256", None, &alice, &bob);
    let noise_xx_psk3 = generate_noise_vector(
        "Noise_XXpsk3_25519_AESGCM_SHA256",
        Some([0x77u8; 32]),
        &alice,
        &bob,
    );

    let (spake_state, spake_msg_b) = spake2::Spake2::<spake2::Ed25519Group>::start_symmetric(
        &spake2::Password::new(b"violet-otter-tango"),
        &spake2::Identity::new(b"fileshare v2 pake/42"),
    );
    let spake_msg_a = hex::decode("53aba973e73391264984c723e07258bfe0140a51a4994b257f542cb63957101e90").unwrap();
    let spake_shared = spake_state.finish(&spake_msg_a).unwrap();

    let out = json!({
        "identity": {
            "seedA": hex::encode(seed_a),
            "peerIdA": alice.peer_id().to_string(),
            "pubA": hex::encode(alice.peer_id().as_bytes()),
            "fingerprintA": alice.peer_id().fingerprint(),
            "seedB": hex::encode(seed_b),
            "peerIdB": bob.peer_id().to_string(),
            "pubB": hex::encode(bob.peer_id().as_bytes()),
            "sasAB": fileshare_core::PeerId::sas(&alice.peer_id(), &bob.peer_id()),
        },
        "rendezvousAuth": {
            "nonce": hex::encode(nonce),
            "host": host,
            "sig": hex::encode(auth_sig),
        },
        "peerRecord": {
            "signedWire": hex::encode(&signed_record_wire),
            "seq": peer_record.seq,
            "expiresAt": peer_record.expires_at,
            "name": peer_record.name,
            "addresses": peer_record.addresses.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
        },
        "manifest": {
            "chunkSize": chunk_size,
            "fileData": hex::encode(&file_data),
            "chunkHashes": [hex::encode(h0), hex::encode(h1)],
            "fileRoot": hex::encode(root0),
            "emptyRoot": hex::encode(root1),
            "signedBytes": hex::encode(&signed_manifest.bytes),
            "signedSig": hex::encode(&signed_manifest.sig),
            "digest": hex::encode(manifest_digest),
            "transferId": DEFAULT_CHUNK_SIZE,
            "transferIdHex": tid.to_string(),
        },
        "messages": encoded_msgs,
        "noiseXx": noise_xx,
        "noiseXxPsk3": noise_xx_psk3,
        "spake2": {
            "nameplate": "42",
            "secret": "violet-otter-tango",
            "entropyA": hex::encode([0x5au8; 64]),
            "msgA": hex::encode(spake_msg_a),
            "msgB": hex::encode(spake_msg_b),
            "sharedKey": hex::encode(spake_shared),
        },
    });

    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
