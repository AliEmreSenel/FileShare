# What's proven

Two kinds of proof: Kani for the code itself, Tamarin for what two devices say
to each other. `formal/check.sh kani` and `formal/check.sh tamarin` run them, and
so do the checks for every version. What isn't here is only tested.

## The code itself: Kani

[Kani](https://model-checking.github.io/kani/) takes the real functions and
tries every input there is, within the limits given here.

| Proven | Limits | Where |
| --- | --- | --- |
| A module gets a function only if it has one of the permissions this asks for, and can do one of the things it's for. Naming the modules it uses is as good as the permission for all modules, and as no other. | Any function that asks for up to two | `fileshare-ipc`, `module/proofs.rs` |
| It signs, connects and is reached only as itself, and calls only the modules it names or was allowed. | Ids of 2 and 3 letters | same |
| What's signed for it says which module and what data in one way only, so it's never what's signed for another module or by FileShare. | Ids of 2, 3, 31 and 32 letters, 8 bytes of data | same |
| Only modules made for a version of the interface that this FileShare has all of run. | All versions | same |
| Wherever a file may be cut, its chunks are all of it: none is empty or too long, and only the last is shorter than the shortest. | Files of 12 bytes, 4 places to cut, chunks of 2 to 5 bytes | `fileshare-core`, `cdc.rs` |
| A list of chunks that's taken is all of its file or goes on, and is never longer than the least length allows. | Files of any size, 3 chunks at a time | same |
| In chunks of one length, as for older versions, they follow each other without a gap, and end where the file does. | Files of any size, in the usual size of such chunks and the smallest and largest allowed. In chunks of any size: files of up to 64 KiB | `fileshare-core`, `manifest.rs` |
| As long as something is missing there's a connection to ask for it on, or something is on its way already. One that was given up on is asked only if all were, and none for more than it answers. What's stuck goes to another one that works. | Up to three connections of any speed, with anything on its way. How long a chunk takes counts as any time there is | `fileshare-core`, `engine/paths.rs` |
| What's asked for, or waits for a slow disk or module, is never more than there's room for, plus one chunk of each transfer. Who has nothing on its way can always ask for something. | Any sizes, and any number of transfers | `fileshare-core`, `engine/line.rs` |
| Whatever a sender sends, also unasked or longer than asked for: what's kept of it is never more than half as much again, and two messages of each transfer. | Any sizes, and any number of transfers | `fileshare-core`, `engine/line.rs` |
| What's noted of the chunks that are there is a set: noting one changes that one only, and the next one missing is the first that isn't there. | 65 to 128 chunks | `fileshare-core`, `store.rs` |

## The protocol: Tamarin

[Tamarin](https://tamarin-prover.com) proves it for any number of devices and
connections at once, against an attacker who is the whole network **and every
module on every device**. It can also get a device's key at any time, and have
any data signed the way modules can. Signatures, hashes and encryption are
taken to be unbreakable.

`tamarin/handshake.spthy`, two devices that know each other's key:

* Each is who it says, and both saw the same handshake, once.
* Nobody else gets the keys, not even with both devices' own keys later.
* Nobody in between can talk them into the suite they like less.

`tamarin/files.spthy`, files after that:

* A device accepts only what the sender signed, for this very device.
* What it stores is what was sent, whatever modules on either side do to
  chunks on their way, undo, or say they had already.

`tamarin/login.spthy`, logging in at servers, of which the attacker runs some:

* Who gets in is the device itself, once, and it meant this very server.
  Whatever it signs for others is worth nothing here.

`check.sh` also drops one rule at a time from the models and expects Tamarin to
find the attack: modules' signatures without a start of their own, chunks that
aren't checked, a server that believes what it's told that it's called, and a
handshake that doesn't cover the offer of suites. The last two were so once.

## Pairing with a code: ProVerif

`proverif/` has the older models, among them the only one of the handshake with
a pairing code. The checks don't run them.

## What isn't proven

* That the Tamarin and ProVerif models are what the code does. They're written
  by hand from `docs/PROTOCOL.md`.
* WebAssembly's own walls (wasmtime), the system, and the cryptography.
* What modules do to whole files before they're signed and after they're
  checked, and anything one with `disk`, `programs`, `administrator` or full
  trust does. The user trusts them with it.
* What a module that can `receive` reads in the folder for received files. The
  user is told when they add it.
* That nobody can get in the way. If every way to a device leads through relays
  that let nothing through, nothing gets there. Relays see who sends to whom,
  when, and how much. A device that's connected can keep this one
  busy with what costs it nothing, and strangers with handshakes. Whoever is on
  the same network can announce a code as their own and make many devices up,
  and on public servers others can crowd out what a device says about itself.
  They only keep devices from finding each other: nobody passes for another.
* That whatever looks the same is taken for the same name. What does is Unicode's
  list of letters that are easily confused.
* That devices find each other over the DHT or Nostr when their clocks differ by
  more than 15 hours. On the same network and at a server the clock is no matter.
* What happens when the disk loses what it had saved, or when two devices have
  the same key, because someone copied FileShare's folder.
* That it always finishes with modules: one can always make a transfer fail.
