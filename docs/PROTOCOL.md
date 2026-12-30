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
silently downgrading it. Initiators always set it.

Devices with version 0.2 have other suites. Who calls offers one of these last, so
that both hear of it ([other versions](#other-versions)). Who's called by such a
device doesn't say who it is, as such a device doesn't show whom it means to call.
It calls those of its contacts instead that aren't connected.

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
the holder's addresses at once and tries the code on one connection per peer
at a time, stopping at the first wrong-code failure, so one typo costs one
try however many paths there are while a silent address cannot hold up the
right one. Codes expire after 10 minutes by default.

Rendezvous servers limit nameplate lookups that find nothing (and claims of
caller-chosen nameplates not already held by the peer), per IP address (IPv6
per /64): 20 per 10 minutes by default (`rendezvous.nameplate_misses_per_ip`).
Sweeping the million possible nameplates to find codes in use, their holders'
addresses, and to burn them, would take years.

**Key confirmation.** After the handshake, the responder sends one transport
record (nonce 0) containing `"fileshare v2 confirm"`. The initiator must
verify it before using the channel. Afterwards, the responder→initiator
nonces start at 1.

**Transport records.** Each record is `u16be length | AEAD(flag u8 | data)`,
with at most 65 535 bytes of ciphertext. `flag = 1` means more records of
the same message follow. Messages are at most 2 MiB. The nonce is a counter
per direction, and any AEAD failure closes the session.

## Messages

Messages are postcard-encoded `wire::Msg`. Each side begins with
`Hello { version, agent, features, oldest }`: the version of the protocol, 5 now,
and the oldest one it still understands. If both understand the older one of the
two, that's what they speak.

### Other versions

If they don't, they stay connected all the same. Both show the other one as
online, and say which of the two has to be updated. Transfers wait for that, and
none ends because of it. All they say to each other is what's the same in all
versions, for ever:

| | first byte | then |
| --- | --- | --- |
| `Hello` | 0 | `version`, `agent`, `features`, `oldest` |
| `Ping { n }`, `Pong { n }` | 1, 2 | `n` |
| `Profile { name }` | 3 | what I call myself |
| `Waiting { files }` | 17 | so many files wait here for you |

A later version can add something at the end of one, which others don't look at.
They ignore everything else. The first devices with version 5 left out `oldest`,
which counts as 0. For that, the preamble, and `noise5-…` as one of the
suites, have to stay as well.

Version 0.2 knows nothing of this, and hangs up on any other. It's told in its own
words that this is version 2, and if it offers something, that this device needs a
newer one. It shows that to its user and keeps the transfer.

### The same version

| message | from | |
| --- | --- | --- |
| `Offer { id, said, note, share, pages, page }` | sender | Here are files for you. `page` is the first of the `pages` that their list has |
| `Say { id, said, heard }` | both | Everything I say about this transfer now, and the number of what I heard from you last |
| `Over { id, how }` | both | I don't have it (any more), and how it ended if I know |
| `GetList`, `List { id, page, data }` | receiver, sender | Another page of the list |
| `GetCuts { id, of }`, `Cuts { id, of, cuts, not }` | receiver, sender | What are these files, or this part of a large one, made of? The length and hash of each piece, and which files can't be had |
| `Get { id, what }`, `Pieces { id, what, by, data }` | receiver, sender | The pieces at these places. Those of `Pieces` go together, 1 MiB at most |
| `Without { id, what, not }` | sender | These don't come, and because of which files |
| `Got { id, files, bytes, new }` | receiver | So much is here by now, for the sender to show |
| `Shares { id, what }` | several | See [the same for several](#the-same-for-several) |
| `Ping`, `Pong`, `Profile`, `Signal` | both | Is the connection alive, what I call myself, and what isn't about transfers |

Whoever is asked for something always answers, or the session ends. So nobody has
to guess when to ask again.

Both ends keep to the same bounds, and one that doesn't loses the session:

* A message is at most 2 MiB, a page of the list at most 1 MiB, also when it's
  unpacked.
* `GetCuts` is about at most 4,096 files, and at most 16 MiB of a large one.
  `Cuts` has at most 16,384 pieces, `Get` 1,024.
* A note is at most 4,096 bytes, a device's name 128. The sender cuts longer ones
  at the end of a character. Whoever shows a text from elsewhere leaves out
  control characters and those that nobody can see.

`Profile { name }` follows `Hello` on every session, and is sent again when
the name changes. It is the only way a device name travels between
devices: records published to rendezvous servers and public DHTs carry
keys and addresses only, and the name is added solely to records on the
local network (the Nearby list). A received name is display-only and never
replaces a nickname the user gave the contact.

**Pieces that are changed on their way.** Modules can change pieces
(`MODULES.md`), and FileShare's own compression (`zstd`) is one of these. A
device lists each it has as `pack:<id>=<text>` in `Hello.features`, where the
text is up to the module, 200 bytes at most, and sends another Hello when they
change. The sender's module decides by it whether to change what a transfer
sends, leave it or end the transfer. `Pieces.by` has the modules in the order
they changed it, only such that the receiver has too. The receiver undoes it in
reverse, each result at most 64 KiB larger than the largest piece, then checks
each piece's hash. So a module can stop a transfer, but not alter it.

For compression the sender tries up to four blocks of 64 KiB, at random places of
a file above 1 MiB. If none of them gets smaller, that file goes as it is.
Others are compressed, small pieces that go together as one.

## Files

All files of a transfer, one after the other, are one long tape of bytes.
Whatever is asked for, here, or missing is said by its place on that.

**The list** has each file's path, size, time and mode, folder by folder, in pages
of about 64 KiB (postcard, compressed with zstd). The first one comes with the
offer, all others when they're asked for. So there can be any number of files, and
neither side has all of them in memory. The receiver checks that each path stays
in the folder and can be stored on every system, and that they're in order: none
is there twice. If there are more files or bytes than the offer said, it's over:
nobody said yes to those.

**What a file is made of** is only read when the receiver asks for it, so an offer
is there at once, whatever its size. Files are cut where their content says so
(FastCDC). What's the same in two files or two places, or was there before
something was put in ahead of it, gives the same pieces then, and is sent once.

| file | pieces |
| --- | --- |
| up to 256 KiB | one |
| up to 1 GiB | 16 to 256 KiB, most around 64 |
| up to 1 TiB | 256 KiB to 1 MiB, most around 512 KiB |
| larger | 1 MiB |

A large file is cut in windows of 16 MiB, each from its start on. A receiver only
sees to it that no piece is above 1 MiB, and that they're as long as what it asked
about.

* `hash = BLAKE3-derive-key("fileshare v2 chunk", piece)`

Nothing of this is signed: who it came from is known from the connection, and
that nobody changed it. What comes from elsewhere (a module, or one of several who
are sent the same) is only taken if it has the hash that the sender gave.

## The same for several

Several people who are sent the same files can pass on to each other what they
have. Then the sender's connection isn't shared among them: each gets another
piece from the sender first, and has it for the others.

To each of them it's a transfer of its own from the sender. All of these offers
have the same `Share { id, with }`: `with` is who else takes part. What they call
the transfer among each other, the *common id*, is the start of
`BLAKE3-derive-key("fileshare v2 shared list", id ‖ the list's pages)`. So only
those who were sent exactly the same have anything to do with each other.
A device takes part only if its user has agreed to that with the sender and
the other one, whatever `with` says: see [Groups](#groups). It gives nothing to
anyone else, and asks nobody else. It also doesn't where a module changes the
pieces in a way that only it can undo.

All of it goes over sessions like any other, as `Shares { id, what }`, by places
on the tape.

| `what` | from | |
| --- | --- | --- |
| `Turn { nth, of, near }` | the sender, with the id of the transfer | Which of how many you are that take part now, and which of the others to connect to. Of 0: everyone has it, nobody needs anything of you any more. |
| `Here { new }` | the others, as are all below | I take part. If that's `new`, you say so too. The answer is `Has`, with all that's there. Its id is only a proof that I know the common one: the first 16 bytes of `BLAKE3-derive-key("fileshare v2 share here", id ‖ from ‖ to)`. |
| `Has { ranges }` | | These are here, checked and stored. |
| `Asked { ranges }` | | These are on their way to me. |
| `Gone` | | I don't take part for now: it's paused, or over. |

They ask each other with `Get`, and the answers are those the sender would give,
with the common id. What files are made of only the sender says. Everyone asks
for that well ahead, so that they can go on for a while when the sender is away.
Nobody gives anything, or says the common id, to someone whose `Here` hasn't
shown that they know it: who's in `with` but was never sent the files learns
nothing.

* Parts of 64 KiB to 1 MiB belong to one of them each, by their place in the order
  of their ids or by `Turn`. What nobody has is asked of the sender, first one's
  own parts, then a share of the others', then all that's left. So the sender
  sends each about once.
* What one of the others has is asked of them, first what's one's own too. So
  each piece is asked of whom it came to first by one only, who then has it for
  another.
* What someone else has `Asked` for isn't asked for as well, unless it takes them
  too long. Then nobody waits for that one with these pieces a second time,
  whatever they say about them.
* Nobody waits for the others: once nothing else is left, all that's missing is
  asked of the sender. What's on its way from someone slow is asked of someone
  who'd have it sooner.
* Who sends something else than what the sender said isn't asked again in this
  transfer. Someone who doesn't answer gets a rest, 10 s at first and longer each
  time.
* A device connects by itself to at most 8 of the others: those the sender named,
  of those that take part, some near it in the order and some far away, so that
  all are connected through each other. Over a metered connection it gives them
  nothing and connects to none.
* Who has everything keeps it for the others until the sender says that all have
  it, or for 24 hours. The files are where the user has them: what was changed or
  moved since isn't given.
* Nobody is given it without end: three times its size, and 16 MiB more, to each
  of the others. After that their requests get no answer. Who has said more than
  1000 times that they leave, begin anew, or don't have something after all is
  out of it.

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

## How a transfer goes

Each side only ever says everything it has to say about a transfer at once, as
`Said { n, says, waits, wanted }`. `n` grows with each change, and the highest one
counts. So it's no matter if something is lost, comes twice or in another order:
both repeat what they say on each new session and until the other one has heard
it. What's said is saved before.

| `says` | who | |
| --- | --- | --- |
| `Gives` | sender | Here are files for you |
| `Thinks` | receiver | Nobody has answered yet |
| `Takes` | receiver | Yes |
| `Has` | receiver | Everything that's wanted is here: **complete** |
| `No` | receiver | **Declined** |
| `Stops` | either | **Cancelled** |

`waits` is why a side can't go on now: its user paused it, it only has a metered
network, the folder can't be used, there's no room, files can't be read, or a
module is missing. Files move while the receiver says `Takes` and neither side
waits for anything. Only a pause ends by hand. For all else a device looks by
itself whether it's still so, every 2 s at first and every 16 to 64 s later.

There's no transfer that has failed. It goes on, waits and says for what, or is
over because a user said so. What each side does with what it hears is
`engine/rules.rs`, and proven (`formal/README.md`).

* **Pull.** The receiver asks what files are made of some way ahead, and for
  pieces as fast as they come: at most 512 are on their way, and as many bytes
  as `max_inflight` full ones have. It asks first for the files its user wants
  first, but that's only a wish: what's here by when depends on much else.
* **Multipath.** A device can be reached over several sessions at once: one
  directly over each network it is on (Ethernet, Wi-Fi, a VPN), one through each of
  the other device's relays while nothing direct works, and one over
  Bluetooth, up to `max_sessions_per_peer` (4). While files move, the paths
  that are missing are tried (at once, then every 5 to 60 s); each side sees
  to its own networks. Extra networks are left alone when they are metered
  and `pause_on_metered` is on. The receiver measures each session's speed, keeps about
  4 s of requests queued on it, and asks for each piece where it arrives
  soonest. A path adding less than 2 % is only kept as a spare. One that goes
  silent (2 s or more, depending on its speed) loses its pieces to the others.
  A piece may take a slow path a minute: every time limit, the idle timeout
  included, counts from the last bytes that came, not from the last message.
* **Durability.** What comes is written to `<dest>/.fileshare-<id>/<file>.part`.
  Every 2 s that's synced, and only then noted as safe. A file that's all safe is
  moved to its place, under a name that's free, and that name is noted before. A
  folder that was there already isn't added to: the new one is `photos (1)`.
* **Resume.** After a restart, files that nobody has touched since are gone on
  with where they were. Of others, such as after a crash or a power cut, what was
  safe is checked against its hash and only fetched again if it isn't there.
* **Endings.** A transfer that has ended here is kept until the other side has
  heard it, also if the user took it off the list. A device is looked for only
  to tell it that for 7 days, and told whenever it comes by after that.
* **Reconnection.** Whoever has a transfer that could go on looks for the other
  device, with growing breaks and without end. Every known address is dialled at
  once, and the first *authenticated* session wins.
* **Files that can't be read.** All others come first. The sender says for which
  files that's so and why (`Not`): it's away with its drive or was moved or
  deleted, it can't be read, or it's another one by now. When nothing else is
  left the receiver says that it waits for files. The sender looks by itself
  whether they're back, and says so. Its user can also send without them, or
  send a changed one as it is now, as a transfer of its own. The receiver's
  user can do without them, too.
* **Files that can't be saved** come last in the same way. A drive that's away or
  full makes all of it wait.
* **What's here already.** The receiver knows each piece's hash before it asks for
  it. One that's in another file of the transfer, or in one that came earlier *from
  the same device*, is copied from there and checked. Others aren't used, or
  someone could find out what's here by offering it. If it can't be read it's
  fetched. What's on its way already isn't asked for twice.
* **What a device may cost.** Whatever comes from others, each step takes
  little time, and what's kept for them has an end:
  * Replies wait for a peer that reads slowly, up to 4 MiB. Then nothing more
    is read from it until it takes some.
  * A piece with the wrong content is asked for again. After three of one file
    that file waits, as one that has changed.
  * Devices the user has done nothing about (didn't add, verify, name, send
    something to, or take something from) are strangers. They can only connect if
    this device is discoverable or they have its link. At most 64 of them are
    connected, have at most 64 offers of 16 MiB together, and 256 are remembered.
    A new one takes the place of one that wants nothing, or has withdrawn its
    offer. Nobody else is ever turned away because of them.
  * Devices the user knows can have tens of thousands of offers waiting for an
    answer: 256 MiB of them, 4 KiB more counted for each. Of what they offered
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
  * What was asked for on one path and doesn't come is asked for on another, as
    soon as that would be quicker: what's overdue is taken to need as long again
    as it already did. A path that doesn't answer for 8 s gets a rest.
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
  The other device isn't told of that. But when somebody comes in over a relay
  while there's a direct connection to them, that one is checked in the same way.
* **Unfinished files that vanish** or get shorter under the receiver are fetched
  again.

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
