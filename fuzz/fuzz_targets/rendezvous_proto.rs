#![no_main]

use fileshare_rendezvous::proto::{
    decode_relay_frame, encode_relay_frame, ClientMsg, ServerMsg, MAX_TEXT_FRAME_BYTES,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((chan, payload)) = decode_relay_frame(data) {
        let re = encode_relay_frame(chan, payload).expect("decoded relay frame must re-encode");
        assert_eq!(re.as_slice(), data);
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(cmsg) = ClientMsg::decode_json(text, MAX_TEXT_FRAME_BYTES) {
            let enc = cmsg.encode_json().expect("decoded ClientMsg must re-encode");
            let dec = ClientMsg::decode_json(&enc, MAX_TEXT_FRAME_BYTES)
                .expect("re-encoded ClientMsg must decode");
            assert_eq!(cmsg, dec);
        }

        if let Ok(smsg) = ServerMsg::decode_json(text, MAX_TEXT_FRAME_BYTES) {
            let enc = smsg.encode_json().expect("decoded ServerMsg must re-encode");
            let dec = ServerMsg::decode_json(&enc, MAX_TEXT_FRAME_BYTES)
                .expect("re-encoded ServerMsg must decode");
            assert_eq!(smsg, dec);
        }
    }
});
