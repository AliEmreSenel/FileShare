# What's proven

Of the code itself, never of a description of it. `formal/check.sh` proves all of
it, and so do the checks for every version. What isn't here is only tested.

[Kani](https://model-checking.github.io/kani/) takes the real functions and
tries every input there is, within the limits given here.

| Proven | Limits | Where |
| --- | --- | --- |
| A module gets a function only if it has one of the permissions this asks for, and can do one of the things it's for. Naming the modules it uses is as good as the permission for all modules, and as no other. | Any function that asks for up to two | `fileshare-ipc`, `module/proofs.rs` |
| It signs, connects and is reached only as itself, and calls only the modules it names or was allowed. | Ids of 2 and 3 letters | same |
| What's signed for it says which module and what data in one way only, so it's never what's signed for another module. | Ids of 2, 3, 31 and 32 letters, 8 bytes of data | same |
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
| Whatever the device's key signs, it's for one purpose and one text: a signature for one is worth nothing for any other, nor for TLS. All signing goes through this. | Any two of the purposes, and 16 bytes of data, which is more than what one start is longer than another | `fileshare-core`, `id.rs` |
| Who's at the other end is only taken from who signed this very connection: the key it has there, and all that was said on it. | Any 0 to 97 bytes instead of a signature. Nobody can forge one | `fileshare-core`, `crypto.rs` |
| Nobody gets in at a server without the device's own signature for this server and this time. | A name of 32 letters. Nobody can forge a signature | `fileshare-rendezvous`, `proto.rs` |

## Someone in between

That nobody on the way can read or change anything, relays included, is what
[Noise](https://noiseprotocol.org) promises for its pattern XX, which others have
[analysed](https://noiseexplorer.com/patterns/XX/). FileShare adds its own signatures to it, and what both sides had said before
it began. That this is put together right is tested with real connections and
someone in between who changes, repeats, leaves out and makes up what's said
(`fileshare-netsim`, `malicious.rs`; `crypto.rs`; for groups `fileshare-core`,
`tests/shares/liars.rs`).

## Pairing with a code: ProVerif

`proverif/` has the older models, among them the only one of the handshake with
a pairing code. The checks don't run them.

## What isn't proven

* That nobody in between can read or change anything: see above.
* WebAssembly's own walls (wasmtime), the system, and the cryptography: Noise as
  the `snow` library has it, Ed25519 signatures, BLAKE3.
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
