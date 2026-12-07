# FileShare v2 browser client: tests

The browser client lives in `crates/fileshare-server/static/v2/` and is served
by the server at `/p2p`. This directory holds its tests.

| Test | What it checks | Command |
| --- | --- | --- |
| `test/vectors.test.mjs` | JS encoders and crypto match Rust byte-for-byte (`vectors/golden.json`) | `node --test test/vectors.test.mjs` |
| `test/transfer.test.mjs` | Client-to-client transfer over PAKE, pause/resume/cancel, bad-code lockout | `node --test test/transfer.test.mjs` |
| `crates/fileshare-webrtc/tests/golden.rs` | `golden.json` equals the Rust reference output | `cargo test -p fileshare-webrtc --test golden` |
| `crates/fileshare-webrtc/tests/js_interop.rs` | Native `Node` <-> JS client over the rendezvous relay | `cargo test -p fileshare-webrtc --test js_interop` |
| `crates/fileshare-webrtc/tests/browser.rs` | Headless Chromium client <-> native `Node` over WebRTC, both directions | `FILESHARE_CHROMIUM=/path/to/chromium cargo test -p fileshare-webrtc --test browser` |

Both JS suites also run under `bun test`. The browser test is skipped, and
prints a SKIP line, when no Chromium binary is found.

## Regenerating the golden vectors

`vectors/golden.json` is produced by the Rust reference encoder and is
deterministic (fixed identities, fixed Noise keys, seeded SPAKE2 scalars):

```sh
cargo run -p fileshare-webrtc --example gen_vectors > web/vectors/golden.json
```

Run the drift test after any change to the encoder or the vectors.
