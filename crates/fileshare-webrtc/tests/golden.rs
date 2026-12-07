//! Fails when `web/vectors/golden.json` no longer matches the Rust reference
//! encoder in `examples/gen_vectors.rs`. The JS tests check the JS client
//! against that same file.

#[allow(dead_code)]
#[path = "../examples/gen_vectors.rs"]
mod gen_vectors;

#[test]
fn golden_vectors_match_rust_reference() {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../../../web/vectors/golden.json")).unwrap();
    assert_eq!(
        gen_vectors::build_vectors(),
        expected,
        "web/vectors/golden.json is stale; regenerate with: \
         cargo run -p fileshare-webrtc --example gen_vectors > web/vectors/golden.json"
    );
}
