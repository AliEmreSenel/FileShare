#![no_main]

use fileshare_core::manifest::{Manifest, SignedManifest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(sm) = postcard::from_bytes::<SignedManifest>(data) {
        let _ = sm.digest();
        if let Ok(manifest) = sm.verify() {
            // Re-validating an already verified manifest must always succeed.
            assert!(manifest.validate().is_ok());
        }
    }

    if let Ok(m) = postcard::from_bytes::<Manifest>(data) {
        let _ = m.validate();
    }
});
