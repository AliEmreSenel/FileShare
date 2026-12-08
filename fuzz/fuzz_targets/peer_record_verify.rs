#![no_main]

use fileshare_core::discovery::SignedPeerRecord;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(spr) = postcard::from_bytes::<SignedPeerRecord>(data) {
        let _ = spr.verify(1_700_000_000);
        let _ = spr.verify(0);
    }

    // Also exercise raw (sig || bytes) framing directly so mutations reach
    // Ed25519 + PeerRecord decoding even without outer postcard length prefixes.
    if data.len() >= 64 {
        let spr = SignedPeerRecord {
            sig: data[..64].to_vec(),
            bytes: data[64..].to_vec(),
        };
        let _ = spr.verify(1_700_000_000);
    }
});
