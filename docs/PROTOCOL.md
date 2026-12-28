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

Each lists first what's fastest for it: AES where the processor does it, which
is several times as fast, and otherwise ChaCha, as AES is slow then. The
responder takes the initiator's order if its own begins with AES, and its own
otherwise. So it's AES only if both are quick at it.

`flags & 2` (*bound*) means both sides use the cleartext exchange, the
preamble bytes followed by the reply bytes exactly as sent, as the Noise
prologue. A man in the middle who removes a suite from the offer, changes
the reply or clears the flag then makes the handshake fail instead of
silently downgrading it (the attack the ProVerif model in
`formal/proverif/handshake_noise_xx.pv` found). Initiators always set it.
Responders still accept an initiator without it, so older senders keep
working, but an initiator that sets it needs a responder that knows it:
devices from before the change can't be dialled by newer ones.

## Noise suites

| id | Noise pattern |
| --- | --- |
| `noise5-xx-25519-chachapoly-blake2s` | `Noise_XX_25519_ChaChaPoly_BLAKE2s` (`XXpsk3` with PAKE) |
| `noise5-xx-25519-aesgcm-sha256` | `Noise_XX_25519_AESGCM_SHA256` (`XXpsk3` with PAKE). |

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

**Pairing codes.** A code is `nameplate-word-word…`: the nameplate is
published (rendezvous server, LAN) so the other device can find the code's
holder, and the rest is the SPAKE2 password. The holder lets **one** device
pair with a code: after the first successful handshake the code is used,
withdrawn from the server and the LAN, and any other device trying it is
refused. The device that paired is marked verified on both sides.

A failed handshake only counts as a guess when the code's key was actually
tried, that is the code was wrong: the responder can't decrypt message 3,
or the initiator can't verify the key confirmation. Both report it as an
authentication error. Three wrong codes burn the code. The initiator dials
all the holder's addresses at once but runs the handshakes one at a time,
and stops at the first wrong-code failure, so one typo costs one try
however many paths there are. Codes expire after 10 minutes by default.

Rendezvous servers limit nameplate lookups that find nothing, per IP
address (IPv6 per /64): 20 per 10 minutes by default
(`rendezvous.nameplate_misses_per_ip`). Sweeping the million possible
nameplates to find codes in use, their holders' addresses, and to burn
them, would take years.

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
Pong, FileFailed, Profile, ChunkZ, Have, GetChunkMap, ChunkMap, Packed,
Signal, Later, Several and Shares.
Both ends keep to the same bounds, and one that doesn't loses the session:

* A message is at most 2 MiB. The list of files of a transfer goes in one, so
  it has room for some 14,000 files with long names, up to 37,000 with short
  ones. More go in parts (see below).
* All files on such a list have at most 2^27 chunks together, each counted as
  short as it can be (see below). A file that wouldn't fit is cut into chunks of
  1 MiB, so that's 128 TiB. More go in parts too.
* Hashes and chunk maps come in lists of at most 16,384, `Request` and `Have`
  with at most 1,024 ranges.
* A reason or error is at most 4,096 bytes, a device's name 128. The sender
  cuts longer ones at the end of a character. Whoever shows a text from
  elsewhere leaves out control characters and those that nobody can see.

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

Modules can change chunks too (`MODULES.md`). A device lists each such module
it has as `pack:<id>=<text>`, where the text is up to the module, 200 bytes at
most, and sends another Hello when they change. The sender's module decides
by it whether to change a transfer's chunks, leave them or end the transfer.
A changed chunk goes as `Packed { id, file, index, by, data }`, with the
modules in `by` in the order they changed it, `zstd` among them. It's sent only
to peers that list all of these. The receiver has the same modules undo it in
reverse, each result at most 64 KiB larger than the largest chunk, then checks
the hash as for `Chunk`. So a module can stop a transfer, but not alter it.

`Profile { name }` follows `Hello` on every session, and is sent again when
the name changes. It is the only way a device name travels between
devices: records published to rendezvous servers and public DHTs carry
keys and addresses only, and the name is added solely to records on the
local network (the Nearby list). A received name is display-only and never
replaces a nickname the user gave the contact.

To peers that list `0.3`, chunks of up to 256 KiB that were asked for one after
the other go together, as `Several { id, chunks, zstd, data }`: at most 1,024 of
them and 1 MiB, also of several files. They're compressed as one, which makes up
for what short chunks cost otherwise. The receiver checks each one's hash.

## Manifest and hashing

A file is cut into chunks where its content says so (FastCDC). What's the same in
two files or two places, or was there before something was put in ahead of it,
gives the same chunks then, and is sent once. `version` in the manifest says how:

| version | chunks | for |
| --- | --- | --- |
| 4 | Up to 1 GiB 16 to 256 KiB, most around 64. Up to 1 TiB 256 KiB to 1 MiB, most around 512 KiB. Above that all 1 MiB. | peers that list `0.3` |
| 3 | 16 to 256 KiB, most around 64 | peers that don't (0.2) |
| 2 | all of `chunk_size`, but for the last | the same peers, for files above 1 TiB |

How long they are is up to the sender. A receiver only sees to it that a list has
an end: none is above 1 MiB, and but for the last one none is below 4 KiB in
version 4 (64 KiB from 1 GiB on, and 1 MiB from 1 TiB on), or 16 KiB in version 3.

* `chunk_hash = BLAKE3-derive-key("fileshare v2 chunk", data)`
* What stands for a file in the manifest is its `root`:
  * version 4: `BLAKE3-derive-key("fileshare v4 file", size u64le ‖ (len u32le ‖ chunk_hash)*)`.
    For a file of at most `chunk_size` (256 KiB) it's the hash of its only chunk,
    so nobody has to ask for its list.
  * version 3: `BLAKE3-derive-key("fileshare v3 cdc file root\0", (len u32le ‖ chunk_hash)*)`
  * version 2: `BLAKE3-derive-key("fileshare v2 root", chunk_size u32le ‖ size u64le ‖ chunk_hash*)`
* The list of a file comes with `GetChunkMap` and `ChunkMap`, or in version 2,
  where all lengths are known, with `GetHashes` and `Hashes`.
* The manifest is postcard bytes, and the signature covers
  `"fileshare v2 manifest\0" ‖ bytes`. The canonical bytes travel with the
  signature. The receiver requires `manifest.sender == session peer` and, if
  set, `manifest.recipient == self`. An offer it can't take it turns down with
  the reason, and the session goes on.

## Transfers in parts

What doesn't fit into one offer goes in parts, so there's no limit to how many
files can be sent. Each part is a transfer like any other, with a list, a
signature and an id of its own. What follows the list in its manifest,
`(Option<Part>, Option<Share>)`, has a `Part { first, nth, files, bytes, last }`:

* `first` is the id of the first part, and `nth` how many came before this one.
  The id of a later part is the start of
  `BLAKE3-derive-key("fileshare v2 part", first ‖ nth u32le)`. A manifest in
  which that isn't so is malformed.
* `files` and `bytes` are those of all parts, counted before the first was
  offered. That's what the receiver's user is asked about.
* `last` is there in the last part only: how many of the files counted were gone
  by the time it was their turn.

The sender offers a part once it has the receiver's `Done` for the one before,
and prepares it while that one is on its way. An offer that follows a part of
which everything is there takes its place, on both sides, with what their users
said about it: the folder, speed limits, and who paused it. The receiver doesn't
ask its user again, as long as all parts so far are no more than a tenth over
what they said yes to, in files or bytes. It does if they are, and a
second yes is for all that follows. After a no or a cancel, no part follows,
whichever part the other device heard it for. To its users it's one transfer.

Between two parts both sides say that they have all of the first one, but that
it isn't the end (`Done`, then a `Ping`, until its `Pong` arrives). That `Ping`
is another one than for how the transfer ended. So who cancels in between knows
which of the two the other one heard.

A device that doesn't know of parts doesn't look behind the list. It gets
transfers one after the other, and its user is asked for each.

## The same for several

Several people who are sent the same files can pass on to each other what they
have. Then the sender's connection isn't shared among them: each gets another
piece from the sender first, and has it for the others.

To each of them it's a transfer of its own from the sender, with a manifest
signed for them. After the list, all of these have the same `Share { id, with }`:
`id` is what they call it among each other (in parts, the later ones are derived
from it as those of the transfer are), and `with` is who else takes part.
A device takes part only if its user has agreed to that with the sender and
the other one, whatever `with` says: see [Groups](#groups). It gives nothing to
anyone else, and asks nobody else. The sender leaves `Share` out for those who
didn't agree, and where a module changes the chunks.

All of it goes over sessions like any other, as `Shares { id, what }`, to peers
that list `0.3`. Chunks are counted through all files here, each file with as
many as it can have at most, and its last one stands for the rest.

| `what` | from | |
| --- | --- | --- |
| `Turn { nth, of, near }` | the sender, with the id of the transfer | Which of how many you are that take part now, and which of the others to connect to. Of 0: everyone has it, nobody needs anything of you any more. |
| `Here { new }` | the others, as are all below | I take part. If that's `new`, you say so too. The answer is `Has`, with all that's there. Its id is only a proof that I know the common one: the first 16 bytes of `BLAKE3-derive-key("fileshare v2 share here", id ‖ from ‖ to)`. |
| `Has { ranges }` | | These are here, checked and stored. |
| `Asked { ranges }` | | These are on their way to me. |
| `Gone` | | I don't take part for now: it's paused, or over. |

They ask each other with `Request`, and `GetHashes` or `GetChunkMap` where the
sender is away and hasn't said yet what a file is made of. The answers are those
the sender would give, with the common id. Nobody gives anything, or says that
id, to someone whose `Here` hasn't shown that they know it: who's in `with` but
was never sent the files learns nothing.

* Pieces of 16 chunks each, about 1 MiB, belong to one of them, by their place in
  the order of their ids or by `Turn`. A file takes up as many places in that
  order as it has MiB, so that small ones are shared out too. What nobody has is asked of the sender, first one's own
  pieces, then a share of the others', then all that's left. So the sender sends
  each about once.
* What one of the others has is asked of them, first what's one's own too. So
  each piece is asked of whom it came to first by one only, who then has it for
  another.
* What someone else has `Asked` for isn't asked for as well, unless it takes them
  too long. Then nobody waits for that one with these chunks a second time,
  whatever they say about them.
* Nobody waits for the others: once nothing else is left, all that's missing is
  asked of the sender. What's on its way from someone slow is asked of someone
  who'd have it sooner.
* Every chunk is checked with what the sender signed. Who sends something else
  isn't asked again in this transfer, nor is what they said a file is made of
  believed. Someone who doesn't answer gets a rest, longer each time.
* A device connects by itself to at most 8 of the others: those the sender named,
  of those that take part, some near it in the order and some far away, so that
  all are connected through each other. Over a metered connection it gives them
  nothing and connects to none.
* Who has everything keeps the list of it for the others until the sender says
  that all have it, or for 24 hours. The files are where the user has them: what
  was changed or moved since isn't given.

* `ranges` are in order and don't overlap. From the first one that isn't, the
  rest doesn't count.
* Nobody is given it without end: three times its size, and 16 MiB more, to each
  of the others. After that their requests get no answer. Who has said more than
  1000 times that they leave, begin anew, or don't have something after all is
  out of it; what they say within a second counts once.
* A list of chunks someone in it gives comes in full pages: as many chunks as
  were asked for, or the rest of the file. Who gives fewer is out of it. The next
  one is asked after 8 s, then 16 s, and so on.
* Who said they'd give something and didn't isn't asked for that again, also if
  they leave and come back. All of this counts for a transfer with all its parts.

Whoever takes part can see how much of it the others have, and their addresses.
They can't change it, or keep someone from getting it from the sender. They can
make it take longer: at worst some seconds each, once.

## Groups

Who has agreed with whom to pass files on is said between devices beforehand, as
`Signal`s with a JSON object `{"group": note}`:

| note | from | |
| --- | --- | --- |
| `is {id, name, seq, people, asked, heard, yes}` | who made it | This is the group since its change `seq`, with everyone who said yes. You were asked with the change `asked`, and your last answer I know is number `heard`, which was `yes`. |
| `said {id, seq, asked, n, heard, yes, name}` | someone in it | I know the change `seq`. To being asked with the change `asked`, my answer number `n` is `yes`: true, false, or null as long as the user hasn't said anything. |
| `not {id, seq}` | who made it | Since `seq` you aren't in it, or it's gone. |
| `bye {id, seq}` | someone in it | I know. |

A group is its maker's: nobody else says who's in it, and only of oneself one
says whether one wants to. As each says it over a session of their own, nothing
has to be signed. Both repeat what they have to say, every minute and whenever
the other one connects, until the answer shows that it was heard. So whatever is
lost, or whoever was away, in the end both know the same.

A device has at most 64 groups of one person, and 8 unanswered invitations from
people its user doesn't know. A group has at most 200 people.

## Transfer state machine

```
sender:   Offered ──Accept──▶ Active ──Done──▶ Completed
             │ Reject             │ Cancel (either side) / Failed
receiver: AwaitingDecision ──user accept──▶ Active ──all files verified──▶ Completed
```

* **Pull.** The receiver fetches the list of each file's chunks, in pages, and
  checks it against the root. It then keeps requests outstanding for as
  many bytes as `max_inflight` full chunks have, up to 512 chunks of small
  files. The sender drops requests beyond 1024 per session. Requests time out
  and are re-issued. Duplicates are ignored.
* **Multipath.** A device can be reached over several sessions at once: one
  directly over each network it is on (Ethernet, Wi-Fi, a VPN), one through each of
  the other device's relays while nothing direct works, and one over
  Bluetooth, up to `max_sessions_per_peer` (4). While files move, the paths
  that are missing are tried (at once, then every 5 to 60 s); each side sees
  to its own networks. Extra networks are left alone when they are metered
  and `pause_on_metered` is on. The receiver measures each session's speed, keeps about
  4 s of requests queued on it, and asks for each chunk where it arrives
  soonest. A path adding less than 2 % is only kept as a spare. One that goes
  silent (2 s or more, depending on its speed) loses its chunks to the others.
  A chunk may take a slow path a minute: every time limit, the idle timeout
  included, counts from the last bytes that came, not from the last message.
* **Durability.** Chunk data is written to
  `<dest>/.fileshare-<id>/<file>.part`. The bitmap is persisted only after
  `fsync` of the data. Completed files are renamed to a unique path, which is
  noted before. The folders are synced once, before the transfer is called
  completed and the staging folder goes: a file whose move was lost until then
  is still in there.
* **Resume.** On every new session, each side sends `Resume` for each live
  transfer. It also re-sends an `Offer` that hasn't been answered, and
  re-sends `Accept` for active transfers. Unknown transfer ids are answered
  with `Cancel`, so stale peers stop retrying.
* **Endings.** A transfer that has ended here is owed to the other side until
  it's sure to have heard: on every session, after `Hello`, comes `Done`,
  `Cancel` or `Reject`, followed by a `Ping`, until its `Pong` arrives. A
  receiver says `Accept` and, to peers that list `have`, `Have` for every
  file before its `Done`, so a sender that missed them knows what arrived.
  What the user removes disappears from their list at once, but is kept until
  then. An offer for something that ended while the two were connected is
  ignored: it was overtaken on a slower session.
* **Reconnection.** Reconnection is automatic for any non-terminal transfer
  that the local side hasn't paused. Capped exponential backoff with jitter
  retries forever. Every known address is dialled concurrently, and the first
  *authenticated* session wins.
* **Control.** Pause and resume are per side. A transfer moves only when
  neither side has paused it. Cancel is terminal for both sides, and the
  receiver deletes its staging data. To peers that list `pause-why`, a
  pause says why (`PauseWhy`): its user paused it, it waits for an
  unmetered network, or it can't save files (or read them, if it's the
  sender). To peers that also list
  `pause-failed`, a side where the transfer *failed* says so with a pause
  (`Failed`) rather than a cancel: the transfer stays alive on the other
  side, and a retry on the failed side resumes both. A failed transfer still
  hears the other side's cancels and pauses. Older peers get a plain pause.
* **Source changes.** The sender re-hashes every chunk it reads. If a
  source file no longer matches what was offered, the sender gives up on that
  file alone and sends `FileFailed { id, file, reason }` (again for every later
  request for it). The receiver stops asking for that file, discards its
  partial data and finishes the others. Nothing unverified is ever written to
  the destination. The transfer ends `Completed` if any file arrived, or
  `Failed` if none could (partial data is then kept, so a retry after the
  file is restored resumes). A retry at the sender is enough: the receiver
  goes on when it hears of it.
* **Missing files.** What can't be read for now is waited for, and nobody gives
  up on it before the sender's user, who is told what it is:
  * If all of the files may be away (the drive or network share they're on is
    gone), the sender pauses.
  * If it's only one file (it was moved or deleted, nobody may read it, another
    program is using it, a read error), the others come first. The sender
    answers a request for it with `Later { id, file }`, and the receiver asks for
    all others. Once it has those, it says `Later` itself. Then the sender
    pauses, or, if it isn't waiting for any file by now, says `Resume`. After a
    `Later` of its own and a `Resume`, the receiver asks for those files again.
    If it wants another one while the sender waits, it says `Later` for that one,
    and the sender goes on. Only peers that list `0.3` are told that: others
    get `FileFailed` at once.
  * In parts, the next one would have to wait for that. So instead of pausing,
    the sender gives up on such files with `FileFailed`, and tells its user which.
  * A file that the receiver can't save comes last in the same way. Then its user
    is asked, and if it still can't be saved the receiver gives up on it, with a
    `FileFailed` of its own that says why.
  * While the files of a send are still being read, before it's offered, it
    waits in the same way.

  The sender looks every 10 seconds whether it can read them again, and then
  goes on. If its user resumes before that, what still can't be read is given
  up on.
* **Dedup.** The receiver knows every chunk's hash before it asks for
  it. A chunk identical to one it already stored (in any file of the
  transfer) is copied locally from disk, re-checked against its hash, and
  never requested. If the copy can't be read back it is fetched instead.
  Identical chunks already on their way are not requested twice.
* **What a device may cost.** Whatever comes from others, each step takes
  little time, and what's kept for them has an end:
  * Replies wait for a peer that reads slowly, up to 4 MiB. Then nothing more
    is read from it until it takes some. A receiver asks for at most 2 MiB of
    hashes at once, so two that receive from each other don't both wait.
  * A chunk with the wrong content is asked for again. After 8 of them the
    transfer fails.
  * Devices the user has done nothing about (didn't add, verify, name, send
    something to, or take something from) are strangers. At most 64 of them are
    connected, have at most 64 offers of 16 MiB together, and 256 are remembered.
    A new one takes the place of one that wants nothing, or has withdrawn its
    offer. Nobody else is ever turned away because of them.
  * Devices the user knows can have tens of thousands of offers waiting for an
    answer: 256 MiB of lists, 4 KiB more counted for each. Of what they offered
    and took back, the last 100 are kept.
  * Of what a device says about other things than transfers (`Signal`s), 1 MiB
    waits to be read. What it says beyond that is lost, for it alone.
* **Relays that don't do their part.** Nobody can read or change what goes
  through a relay, but it can be slow, or keep it all to itself. So as long as
  there's another one, none is relied on:
  * A new connection counts once the other side has said something on it. Until
    then others are tried too, from 3 s on. The end of a handshake may never
    have arrived.
  * While a transfer runs or an offer isn't heard of yet, more relays are tried,
    those first that weren't yet: now and then, and at once when little comes
    over any of them. If there's room for no more, the slowest one goes, if it's
    10 times slower than the best or silent. If what's left would take more than
    30 s, up to as many again are opened in addition, and the slowest are closed
    after 5 s. Who receives decides that: they know how fast each is. If all are
    good enough, nothing changes.
  * There's always room for a direct connection, however many relays are in use,
    and the only one over Bluetooth never makes room for a relay.
  * What was asked for on one path and doesn't come is asked for on another:
    chunks as soon as that would be quicker (what's overdue is taken to need as
    long again as it already did), lists of chunks after 8 s, then 16, and so on.
  * A relay whose connection was of no use is tried after the others the next
    time: 0.6 s later, then 1.2 s, and so on up to 19 s, or as soon as no other
    one is left. It was of no use if it ended in silence, or within 30 s without
    anything of a transfer.
  * If one ends, another one is looked for at once, but no more than every 5 s.
* **Network changes.** The node checks the machine's interfaces every
  two seconds (apps can also call `Node::network_changed` from OS
  callbacks). On a change it advertises its new addresses at once, resets
  redial backoff, and pings every session. Sessions that hear nothing back
  within `probe_timeout` (4 s) are dropped (not Bluetooth, which no network
  change affects), so transfers move to a working
  path in seconds instead of waiting for the 45 s idle timeout.
* **Self-healing.** An active download with nothing in flight (a lost
  reply) is re-pumped on the next tick. A staging file that vanished or
  shrank under the receiver is downloaded again instead of being finalised.

## Records

A device says how it's reached in a `PeerRecord`, signed with its key and good
for a limited time: a name of at most 128 bytes, a handle, and at most 64
addresses, in 8 KiB. Devices sign at most 6 KiB, as an announcement on the local
network has room for that. An address is `scheme://rest`, with nothing in it
that can't be seen. Whoever signs a record checks the same as whoever reads it.

A longer name is cut. Where there's less room (Bluetooth takes 512 bytes, the
BitTorrent DHT 1000), the device signs a shorter record, without the addresses
that are the least use from elsewhere: relays are the last to go. A record
counts as whole or not at all, and never replaces one with a higher `seq`.

On the local network a device answers only for itself, and only if it wasn't
asked the same just before. Of what others announce it remembers a limited
number: those it heard of last.

### Who can find a device

Only those who know its ID: its contacts, and whoever has its link. Everyone
else sees that there's some device, but not which one, and can't read its record
(`fileshare_core::hidden`).

* **In public networks** (BitTorrent, IPFS, Nostr) a device goes by another name
  each week, `name = f · ID` with `f = BLAKE3(ID, week)` as a number, as Tor's
  onion services do it. The name is an Ed25519 key, too, so the device can sign
  what these networks keep under it. The record is encrypted with a key that
  follows from the ID and the week. For 15 hours before and after a week changes
  a device publishes under both names, as clocks can be wrong. On Nostr the key
  that signs events is another one each week as well.
* **Nearby** (mDNS, broadcasts, Bluetooth) it encrypts its record with a key that
  follows from its ID, and those who know it try whether they can read it. A
  question for someone (`QueryPeer`) is an empty message encrypted the same way.
  Its name in mDNS is another one each day and in each network. While it's
  *discoverable*, a switch that's off at first and on while someone is being
  added, it says its record openly.
* **By connecting to it**: who calls adds
  `BLAKE3-keyed(BLAKE3(ID), preamble ‖ reply, first message)` to the first
  message of the handshake. A device that isn't called by its ID hangs up, before
  it says who it is. With a code that isn't needed.

Servers and relays that a device uses do know its ID: they pass on what's for
it. Someone who has recorded a question for a device can ask it again elsewhere,
and see whether anyone answers.
