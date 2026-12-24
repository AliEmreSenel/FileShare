# What's proven

Three kinds of proof, each for what it's good at. The checks run the first two
for every change (`formal/check.sh`).

## The code itself: Kani

[Kani](https://model-checking.github.io/kani/) takes the real functions and
tries every input there is, within the limits given here.

| Proven | Limits | Where |
| --- | --- | --- |
| A module gets a function only if it has one of the permissions this asks for, and can do one of the things it's for. Naming the modules it uses is as good as the permission for all modules, and as no other. | Any function that asks for up to two | `fileshare-ipc`, `module/proofs.rs` |
| It signs, connects and is reached only as itself, and calls only the modules it names or was allowed. | Ids of 2 and 3 letters | same |
| What's signed for it says which module and what data in one way only, so it's never what's signed for another module or by FileShare. | Ids of 2, 3, 31 and 32 letters, 8 bytes of data | same |
| Only modules made for a version of the interface that this FileShare has all of run. | All versions | same |
| The chunks of a file follow each other without a gap, and end where it does. | Files of any size, in the chunk size FileShare uses and the smallest and largest allowed. In chunks of any size: files of up to 64 KiB | `fileshare-core`, `manifest.rs` |

Text is hard for Kani, so names and paths have ordinary tests that go through
every short one, made of all the kinds of characters or parts that matter:
`no_accepted_name_leaves_its_folder` (`manifest.rs`) and
`no_path_leaves_what_was_allowed` (`module_host/files.rs`, for modules).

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

`check.sh` also drops one rule at a time from the models and expects Tamarin to
find the attack: modules' signatures without a start of their own, chunks that
aren't checked, and a handshake that doesn't cover the offer of suites, as it
was once.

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
* That it always finishes: a module can always make a transfer fail.
