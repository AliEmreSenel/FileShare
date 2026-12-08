#![no_main]

use fileshare_core::wire::Msg;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = Msg::decode(data) {
        // Any successfully decoded message must roundtrip cleanly when re-encoded.
        if let Ok(encoded) = msg.encode() {
            let redecoded = Msg::decode(&encoded).expect("valid Msg must re-decode");
            assert_eq!(msg, redecoded);
        }
    }
});
