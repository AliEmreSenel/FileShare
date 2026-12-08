# FileShare v2 transfer protocol

The normative reference is the code in `crates/fileshare-core`. This document
explains it.

## Identities

A device identity is an Ed25519 keypair. `PeerId` is the 32-byte public key,
written as lowercase unpadded base32 (52 characters). Its *fingerprint* is
`BASE32(BLAKE3-derive-key("fileshare v2 fingerprint", pk)[..10])` in groups
of four. The *SAS* for two peers is five words indexed by
`BLAKE3-derive-key("fileshare v2 sas", min(pk_a,pk_b) ‖ max(pk_a,pk_b))[..5]`.

## Link and preamble

Every transport yields a reliable byte stream. The initiator sends:

```
"FSV2" | u8 n | n × (u8 len | suite id) | u8 flags | u8 len | nameplate
```

`flags & 1` means a PAKE-bound handshake for the code whose public half is
`nameplate`. The responder answers `u8 len | suite id`, where length 0 means
no common suite.

## Noise suites

| id | Noise pattern |
| --- | --- |
| `noise-xx-25519-chachapoly-blake2s` | `Noise_XX_25519_ChaChaPoly_BLAKE2s` (`XXpsk3` with PAKE) |
| `noise-xx-25519-aesgcm-sha256` | `Noise_XX_25519_AESGCM_SHA256` (`XXpsk3` with PAKE). Uses only WebCrypto primitives. |

Handshake records are `u16be length | noise message`. The Noise static keys
are fresh per connection and are bound to the device identity with an
identity payload inside handshake messages 2 (responder) and 3 (initiator):

```
payload = PeerId (32) | Ed25519 sig (64) over
          "fileshare v2 noise identity\0" | own Noise static pk | h
```

`h` is the handshake hash immediately before that message is written. The
verifier reads it before decrypting the message.

**PAKE binding.** Before Noise, both sides run symmetric SPAKE2 (Ed25519
group) with password = the code's secret words and identity =
`"fileshare v2 pake/" ‖ nameplate`. Each sends one `u16be length | message`
record, initiator first. The 32-byte output is the Noise `psk` at position 3.

**Key confirmation.** After the handshake, the responder sends one transport
record (nonce 0) containing `"fileshare v2 confirm"`. The initiator must
verify it before using the channel. Afterwards, the responder→initiator
nonces start at 1.

**Transport records.** Each record is `u16be length | AEAD(flag u8 | data)`,
with at most 65 535 bytes of ciphertext. `flag = 1` means more records of
the same message follow. Messages are at most 2 MiB. The nonce is a counter
per direction, and any AEAD failure closes the session.

## Messages

Messages are postcard-encoded `wire::Msg`: Hello, Offer, OfferReply,
GetHashes, Hashes, Request, Chunk, Control, Resume, Done, Error, Ping,
Pong, FileFailed, Profile, ChunkZ and Have. Decoders enforce size bounds,
and any decode error closes the session.

`Hello.features` says what else a peer understands. A sender sends
`ChunkZ` (a zstd-compressed chunk) only to peers that list `zstd`, and only
when compression saves at least ~6%. It doesn't try for well-known
compressed formats (images, video, audio, archives), and a file whose
chunks keep failing to shrink is only re-probed every 32nd chunk. The
receiver decompresses into a buffer no larger than the maximum chunk size
and checks the hash of the result exactly as for `Chunk`. A receiver sends
`Have { id, file, ranges }` (batched, about twice a second) for chunks it
has verified and stored, to peers that list `have`. That lets the sender
show what really arrived rather than what it sent.

`Profile { name }` follows `Hello` on every session, and is sent again when
the name changes. It is the only way a device name travels between
devices: records published to rendezvous servers and public DHTs carry
keys and addresses only, and the name is added solely to records on the
local network (the Nearby list). A received name is display-only and never
replaces a nickname the user gave the contact.

## Manifest and hashing

* `chunk_hash = BLAKE3-derive-key("fileshare v2 chunk", data)`
* `root = BLAKE3-derive-key("fileshare v2 root", chunk_size u32le ‖ size u64le ‖ chunk_hash*)`
* The manifest is postcard bytes, and the signature covers
  `"fileshare v2 manifest\0" ‖ bytes`. The canonical bytes travel with the
  signature. The receiver requires `manifest.sender == session peer` and, if
  set, `manifest.recipient == self`.

## Transfer state machine

```
sender:   Offered ──Accept──▶ Active ──Done──▶ Completed
             │ Reject             │ Cancel (either side) / Failed
receiver: AwaitingDecision ──user accept──▶ Active ──all files verified──▶ Completed
```

* **Pull.** The receiver fetches each file's hash list (`GetHashes`, in pages)
  and checks it against the root. It then keeps up to `max_inflight` chunk
  requests outstanding, spread over all live sessions to the peer
  (multipath). Requests time out and are re-issued. Duplicates are ignored.
* **Durability.** Chunk data is written to
  `<dest>/.fileshare-<id>/<file>.part`. The bitmap is persisted only after
  `fsync` of the data. Completed files are renamed to a unique path.
* **Resume.** On every new session, each side sends `Resume` for each live
  transfer. It also re-sends an `Offer` that hasn't been answered, re-sends
  `Accept` for active transfers, re-sends `Done` for completed transfers, and
  sends any `Cancel` or `Reject` it still owes. Unknown transfer ids are
  answered with `Cancel`, so stale peers stop retrying.
* **Reconnection.** Reconnection is automatic for any non-terminal transfer
  that the local side hasn't paused. Capped exponential backoff with jitter
  retries forever. Every known address is dialled concurrently, and the first
  *authenticated* session wins.
* **Control.** Pause and resume are per side. A transfer moves only when
  neither side has paused it. Cancel is terminal for both sides, and the
  receiver deletes its staging data.
* **Source changes.** The sender re-hashes every chunk it reads. If a
  source file was deleted, can't be read, or no longer matches what was
  offered, the sender gives up on that file alone and sends
  `FileFailed { id, file, reason }` (again for every later request for it).
  The receiver stops asking for that file, discards its partial data and
  finishes the others. Nothing unverified is ever written to the
  destination. The transfer ends `Completed` if any file arrived, or
  `Failed` if none could (partial data is then kept, so a retry after the
  file is restored resumes).
* **Dedup.** The receiver knows every chunk's hash before it asks for
  it. A chunk identical to one it already stored (in any file of the
  transfer) is copied locally from disk, re-checked against its hash, and
  never requested. If the copy can't be read back it is fetched instead.
  Identical chunks already on their way are not requested twice.
* **Network changes.** The node checks the machine's interfaces every
  two seconds (apps can also call `Node::network_changed` from OS
  callbacks). On a change it advertises its new addresses at once, resets
  redial backoff, and pings every session. Sessions that hear nothing back
  within `probe_timeout` (4 s) are dropped, so transfers move to a working
  path in seconds instead of waiting for the 45 s idle timeout.
* **Self-healing.** An active download with nothing in flight (a lost
  reply) is re-pumped on the next tick. A staging file that vanished or
  shrank under the receiver is downloaded again instead of being finalised.

## Sealed mailbox transfers

Tiny transfers can travel through a rendezvous server's mailbox while the
recipient is offline. This is opt-in on both clients (`[mailbox] enabled`),
and the server enforces its own size limit.

- Payload: `postcard(SealedPayload { manifest: SignedManifest, files: Vec<bytes> })`,
  containing every file in full.
- Box: `"FSB1" || eph_pub || ChaCha20-Poly1305(key, nonce = 0, aad = "FSB1" || eph_pub || recipient, payload)`.
  - `shared = X25519(eph, montgomery(recipient_ed25519))`.
  - `key = BLAKE3-derive_key("fileshare v2 sealed box", shared || eph_pub || recipient)`.
- Import: open the box, then verify the manifest signature. Require
  `manifest.recipient == me`, and verify every file against its manifest
  root. The transfer then becomes a normal `AwaitingDecision` offer from
  `manifest.sender`, so the consent and trust rules are unchanged. On
  acceptance the files are written locally.
- The sender's transfer stays `Offered`. On the next direct session the
  receiver answers the re-sent offer with `Done`, so the sender completes it.
  If the transfer was delivered directly first, the import is a no-op.
