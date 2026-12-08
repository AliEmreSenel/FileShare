# FileShare v2 Fuzzing (`fuzz/`)

Standalone `cargo-fuzz` (libFuzzer) package — intentionally excluded from the root Cargo workspace via its own `[workspace]` table.

## Targets

| Target | Crate / API | Properties Checked |
| --- | --- | --- |
| `wire_msg` | `fileshare_core::wire::Msg::decode` | No panics or unbounded allocations on arbitrary bytes; decoded messages re-encode and roundtrip identically. |
| `manifest_verify` | `fileshare_core::manifest::{SignedManifest::verify, Manifest::validate}` | No panics on untrusted `SignedManifest` or `Manifest` postcard inputs; verified manifests re-validate cleanly. |
| `peer_record_verify` | `fileshare_core::discovery::SignedPeerRecord::verify` | No panics on untrusted postcard `SignedPeerRecord` or raw `(sig \|\| bytes)` inputs; bounds and expiry checks hold. |
| `crypto_preamble` | `fileshare_core::crypto::{accept, PakeCode::parse}` | Drives `crypto::accept` over an in-memory `AsyncRead + AsyncWrite` stream with both PAKE and non-PAKE policies; asserts suite-count and length invariants (`1..=16` suites, `<= 255`-byte strings). |
| `rendezvous_proto` | `fileshare_rendezvous::proto::{ClientMsg::decode_json, ServerMsg::decode_json, decode_relay_frame}` | No panics on arbitrary JSON text frames or binary `u32be chan \| payload` relay frames; valid messages roundtrip identically. |
| `stun_codec` | `fileshare_nat::stun::{codec::Message::parse, binding_response}` | No panics on arbitrary UDP STUN datagrams; exercises attribute/field iteration, address XOR decoding, error-code parsing, HMAC-SHA1/SHA-256 verification, and UDP Binding response generation. |

## Generating Real Seed Corpora

All initial seed corpora in `fuzz/corpus/<target>/` are generated from genuine encodings produced by `fileshare-core`, `fileshare-rendezvous`, and `fileshare-nat` via:

```bash
export TMPDIR=/mnt/data/fs-scratch/tmp-formal
export CARGO_BUILD_JOBS=3
export CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-formal
cargo run --manifest-path fuzz/Cargo.toml --bin gen_corpus
```

## Running Fuzzers

Run each target with `-j1`, a 1 GiB RSS cap, and at least 300 seconds (5 minutes):

```bash
export TMPDIR=/mnt/data/fs-scratch/tmp-formal
export CARGO_BUILD_JOBS=3
export CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-formal

for t in wire_msg manifest_verify peer_record_verify crypto_preamble rendezvous_proto stun_codec; do
  (cd fuzz && cargo +nightly fuzz run "$t" "corpus/$t" -- -j1 -rss_limit_mb=1024 -max_total_time=300)
done
```
