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
| A transfer: sender and receiver may do anything at any time (pause, resume, accept, cancel, restart, lose the connection), and messages may come late, twice or in another order. Nothing leads to a state that shouldn't be; files move only if both want that and nobody waits; once they're connected both know the same after three messages, and nobody waits for ever for something that's over. | Two devices, by induction from any state there can be. Fewer than 2^64 changes of one transfer | `fileshare-core`, `engine/rules.rs` |
| One set back to an older state, as from a backup, catches up. Whatever the other side says, also against all rules, changes only what's known of the other side. A file that couldn't be read and then can be is never waited for in vain. | same | same |
| Which bytes and files are here, wanted, left out: what's put in is in, what's taken out isn't, nothing else changes, and what comes next is the first there is. So a transfer is only complete if every wanted file has its place or was left out. | Any numbers. Sets with up to two separate parts at first, as nothing looks further than the next one | `fileshare-core`, `engine/ranges.rs` |
| Every piece that's known and not here is in one state, and in the list to ask for only if it can be. Of those with the same content one comes, and whoever waits for it gets it too, or one of those that wait comes instead. | Any state of up to two pieces, and one more | `fileshare-core`, `engine/pieces.rs` |
| Every part of a large file is asked about unless it's here, and none twice. | Files of up to two parts of 16 MiB | `fileshare-core`, `engine/get.rs` |
| Wherever a file may be cut, its chunks are all of it: none is empty or too long, and only the last is shorter than the shortest. | Files of 12 bytes, 4 places to cut, chunks of 2 to 5 bytes | `fileshare-core`, `cdc.rs` |
| As long as something is missing there's a connection to ask for it on, or something is on its way already. One that was given up on is asked only if all were, and none for more than it answers. What's stuck goes to another one that works. | Up to three connections of any speed, with anything on its way. How long a chunk takes counts as any time there is | `fileshare-core`, `engine/paths.rs` |
| What's asked for, or waits for a slow disk or module, is never more than there's room for, plus one chunk of each transfer. Who has nothing on its way can always ask for something. | Any sizes, and any number of transfers | `fileshare-core`, `engine/line.rs` |
| Whatever a sender sends, also unasked or longer than asked for: what's kept of it is never more than half as much again, and two messages of each transfer. | Any sizes, and any number of transfers | `fileshare-core`, `engine/line.rs` |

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

`tamarin/hidden.spthy`, devices that don't know each other's:

* Nobody can tell which device is where who wasn't told its ID, by a link or
  because it was discoverable. That holds for what it says nearby and in public
  networks, and for whoever connects to it.

`tamarin/files.spthy`, files after that:

* What a device stores is what was sent to it, whatever modules on either side do
  to pieces on their way, undo, or say they had already, and whatever others who
  are sent the same pass on.
* Nobody is given anything by those others who wasn't sent it too, unless one who
  was tells them what it's called.

`tamarin/login.spthy`, logging in at servers, of which the attacker runs some:

* Who gets in is the device itself, once, and it meant this very server.
  Whatever it signs for others is worth nothing here.

`check.sh` also drops one rule at a time from the models and expects Tamarin to
find the attack: a device that says who it is to whoever connects, modules'
signatures without a start of their own, pieces that
aren't checked, someone who's only named by the sender, a server that believes what it's told that it's called, and a
handshake that doesn't cover the offer of suites. The last two were so once.

## Pairing with a code: ProVerif

`proverif/` has the older models, among them the only one of the handshake with
a pairing code. The checks don't run them.

## What isn't proven

* That the Tamarin and ProVerif models are what the code does. They're written
  by hand from `docs/PROTOCOL.md`.
* WebAssembly's own walls (wasmtime), the system, and the cryptography.
* What modules do to whole files before they're sent and after they're
  checked, and anything one with `disk`, `programs`, `administrator` or full
  trust does. The user trusts them with it.
* What a module that can `receive` reads in the folder for received files. The
  user is told when they add it.
* That a device's name for a week in a public network can't be told from any
  other's without its ID. That's how Tor hides its onion services, too. What a
  device's addresses give away by themselves, to whoever runs such a network,
  isn't hidden.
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
* That it always finishes with modules: one can always keep a transfer waiting.
* What the proofs above take for granted: Rust's own maps and sets work, what
  was synced is on the disk, nobody else writes into the folder for unfinished
  files, two pieces with the same BLAKE3 hash are the same, and a file that has
  the same size and time as before has the same content.
* That what the proven parts decide is done: reading, writing, saving, moving
  files to their place, and sending. That's tested, also with everything
  happening at random (`engine/chaos.rs`).
* That groups are as fast as they can be, and that everybody gets all of it with
  the sender gone: the others only know what files are made of as far as the
  sender had said so.
