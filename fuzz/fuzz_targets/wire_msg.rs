#![no_main]

use fileshare_core::wire::Msg;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = Msg::decode(data) {
        // What one device takes, it can also say, and it means the same.
        let encoded = msg.clone().encode().expect("a decoded Msg encodes");
        assert_eq!(Msg::decode(&encoded).expect("and decodes"), msg);
    }
});
