# ProVerif Models for FileShare v2

These models formalize the FileShare v2 cryptographic handshake, PAKE pairing, and signed manifest / chunk verification protocols specified in [docs/PROTOCOL.md](../../docs/PROTOCOL.md) and implemented in [`crates/fileshare-core`](../../crates/fileshare-core/src/).

Verified with **ProVerif 2.05**.

## Models

### 1. `handshake_noise_xx.pv`
Models the preamble suite negotiation (`FSV2`), `Noise_XX_25519_{ChaChaPoly_BLAKE2s,AESGCM_SHA256}`, Ed25519 identity payload signatures over `"fileshare v2 noise identity\0" || static_pk || h`, and responder key confirmation (`"fileshare v2 confirm"` at nonce 0).

**Assumptions:**
- Symbolic Dolev-Yao network attacker (`net`) with full control over transport frames, ordering, and preamble bytes.
- Idealized Ed25519 signatures, X25519 Diffie-Hellman (with standard commutativity equation), collision-resistant Noise KDF stages, and AEAD encryption.
- Both peers hold long-term Ed25519 identity keys and expect each other's `PeerId`.
- Mirrors the handshake as it was before the preamble was bound (and as it still is with an initiator that doesn't set the *bound* flag): the cleartext preamble is **not** mixed into the Noise prologue.

**Commands & Results:**
```bash
proverif formal/proverif/handshake_noise_xx.pv
```
- `not attacker(sec_ir[])` — **true** (secrecy of initiator-to-responder traffic & keys)
- `not attacker(sec_ri[])` — **true** (secrecy of responder-to-initiator traffic & keys)
- `inj-event(RespAccepted(i, r, s, h)) ==> inj-event(InitSentMsg3(i, r, s, h))` — **true** (responder injective agreement on peer IDs, suite, and handshake hash)
- `inj-event(InitFinished(i, r, s, h)) ==> inj-event(RespAccepted(i, r, s, h))` — **true** (initiator injective agreement + key confirmation)
- `event(InitFinished(i, r, s1, h)) && event(RespAccepted(i, r, s2, h)) ==> s1 = s2` — **true** (no cross-suite confusion)
- `event(NegotiatedSuite(i, r, SUITE_AESGCM)) ==> false` — **false (attack trace found)**: because `crypto.rs` does not pass the cleartext preamble into `snow::Builder::prologue`, an active MITM can rewrite the offered suite list `[ChaCha, AesGcm]` to `[AesGcm]` and downgrade the session preference from `SUITE_CHACHA` to `SUITE_AESGCM` when both peers enable both suites. (Both suites are strong AEADs so secrecy and authentication still hold; cross-suite confusion is impossible because the Noise protocol name hashes into `h0`.)

### 2. `handshake_noise_xx_prologue_fixed.pv`
Companion model of the fix, which `crates/fileshare-core/src/crypto.rs` and the browser client (`crates/fileshare-server/static/v2/noise.js`) now apply: initiators set preamble flag bit 2 (*bound*) and both sides mix the raw cleartext preamble into the Noise prologue (`h0`). The implementation also appends the responder's reply (the chosen suite), which only adds to what the prologue binds. A man in the middle who clears the flag makes the two sides use different prologues, so the handshake fails rather than falling back (tested in `crypto.rs`: `stripping_the_bound_flag_breaks_the_handshake`, `rewriting_the_offered_suites_breaks_the_handshake`).

```bash
proverif formal/proverif/handshake_noise_xx_prologue_fixed.pv
```
- All secrecy and mutual injective authentication queries remain **true**.
- `event(NegotiatedSuite(i, r, SUITE_AESGCM)) ==> false` becomes **true** (suite-preference downgrade prevented).

### 3. `handshake_pake_xxpsk3.pv`
Models the PAKE-bound handshake: cleartext preamble with `flags & 1` and `nameplate`, symmetric SPAKE2 bound to `("fileshare v2 pake/", nameplate)`, `Noise_XXpsk3` with `psk` mixed at position 3, responder key confirmation, and `HandshakeParams { expect: None, pake: Some(code) }`.

**Assumptions & Threat Model:**
- Peer identities are **not** pre-shared (`expect = None`). Authentication relies solely on the transfer code `nameplate-secret`.
- Attacker controls the network and also possesses a compromised Ed25519 device keypair (`sk_eve`), allowing it to attempt active impersonation.
- SPAKE2 is modeled as an idealized PAKE (`pake_msg_i` / `pake_msg_r` constructors with `pake_derive_i` / `pake_derive_r` destructors) that reveals nothing about the secret password `pw` to offline observers and yields matching PSKs if and only if both `(pw, nameplate)` match.
- **Online-guessing bound:** As in any interactive PAKE without rate-limiting in symbolic pi-calculus, an active attacker can test one password guess per online handshake attempt. The implementation (`Node::accept_link` in `crates/fileshare-core/src/engine/mod.rs`) burns the code after **3** wrong codes (only failures after the code's key was used count, so dropped connections don't), and a code pairs **one** device: after the first success it is used and withdrawn. Rendezvous servers also rate-limit nameplate lookups that miss, per IP address. None of this is in the model.

**Commands & Results:**
```bash
proverif formal/proverif/handshake_pake_xxpsk3.pv
```
- `not attacker(pw[])` — **true** (password secrecy)
- `not attacker(sec_pake_ir[])` — **true** (payload/session-key secrecy)
- `not attacker(sec_pake_ri[])` — **true** (payload/session-key secrecy)
- `inj-event(RespPakeAccepted(i, r, np, h)) ==> inj-event(InitPakeSentMsg3(i, r, np, h))` — **true** (Eve cannot authenticate to Responder; injective agreement bound to nameplate + handshake hash)
- `inj-event(InitPakeFinished(i, r, np, h)) ==> inj-event(RespPakeAccepted(i, r, np, h))` — **true** (Eve cannot impersonate Responder to Initiator; key confirmation verified)

### 4. `signed_manifest.pv`
Models end-to-end file transfer over an untrusted relay/server: Noise XX channel establishment, `SignedManifest` creation/verification (binding `transfer_id`, `sender`, `recipient`, and `file_root`), `Hashes` verification against `file_root`, and `Chunk` verification against `chunk_hash`.

**Assumptions:**
- The relay/rendezvous server is malicious (`net` is attacker-controlled and `sk_server` is leaked to the attacker).
- Models sender `A`, intended recipient `B`, and a third honest peer `C`, testing both hash/content substitution ("server changes hashes") and recipient redirection.

**Commands & Results:**
```bash
proverif formal/proverif/signed_manifest.pv
```
- `not attacker(secret_chunk[])` — **true** (relay/server learns neither file contents nor keys)
- `event(ReceiverAcceptedManifest(s, r, tid, root)) ==> event(SenderSignedManifest(s, r, tid, root))` — **true** (server/relay cannot forge manifests, alter roots, or redirect to `C`)
- `inj-event(ReceiverAcceptedChunk(s, r, tid, root, data)) ==> inj-event(SenderOfferedChunk(s, r, tid, root, data))` — **true** (server/relay cannot substitute chunk hashes or file bytes)
