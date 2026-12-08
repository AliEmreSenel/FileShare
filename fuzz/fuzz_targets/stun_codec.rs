#![no_main]

use fileshare_nat::stun::{
    binding_response,
    codec::{
        Integrity, Message, CHANGE_REQUEST, MAPPED_ADDRESS, OTHER_ADDRESS, RESPONSE_ORIGIN,
        XOR_MAPPED_ADDRESS, XOR_PEER_ADDRESS, XOR_RELAYED_ADDRESS,
    },
};
use libfuzzer_sys::fuzz_target;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = Message::parse(data) {
        for attr in msg.attributes() {
            let _ = (attr.kind, attr.value.len());
        }
        for field in msg.fields() {
            let _ = (field.kind, field.value.len());
        }
        let _ = msg.error_code();
        let _ = msg.number(CHANGE_REQUEST);
        for kind in [
            XOR_MAPPED_ADDRESS,
            MAPPED_ADDRESS,
            XOR_PEER_ADDRESS,
            XOR_RELAYED_ADDRESS,
            RESPONSE_ORIGIN,
            OTHER_ADDRESS,
        ] {
            let _ = msg.address(kind);
        }
        let _ = msg.verify(Integrity::Sha1, b"fileshare-fuzz-key");
        let _ = msg.verify(Integrity::Sha256, b"fileshare-fuzz-key");
    }

    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 43210);
    let _ = binding_response(data, peer);
});
