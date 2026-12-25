# What's proven

Four kinds of proof, each for what it's good at. `formal/check.sh` runs all but
the last, and so do the checks for every version. A short part of it, and the
tests listed here, go with every change.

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

Kani is slow at text and at anything with many steps. There, ordinary tests go
through all short cases, made of every kind of part that matters. Each says what
should be so, whatever the code does:

| Tested | Where |
| --- | --- |
| A module can do what the user was told when they allowed it, and no more: every function, for every set of permissions. | `fileshare-ipc`, `module.rs` |
| Nothing is saved after a no, what has ended stays ended, trying again starts anew, and strangers can't fill the list. For transfers of all modules, in every order of six events. | `fileshare-ipc`, `ledger.rs` |
| The user's answer reaches the transfer they were shown, and only that one, though senders can choose the same number for several: for all ways it can be in use by FileShare, another identity and two modules. | `fileshare-ipc`, `embedded.rs` |
| A module speaks only for its own transfers, and what it says can't pass for a device the user knows: all that two modules can say about the same number, in any order. | `fileshare-daemon`, `module_host/mod.rs` |
| What comes over Bluetooth is saved only after a yes, each file whole and as it was sent. A no, or that the user has had enough, counts at once, and both sides hear how it ended: in every order of five things the two can do. | `fileshare-bluetooth`, `opp.rs` |
| A device is found if any way to find devices finds it, whatever the others answer, and nothing else passes for it: any three ways, each doing one of eight things. | `fileshare-core`, `discovery.rs` |
| What's received never overwrites anything, however much arrives at once and whatever it's called. | `fileshare-core`, `engine/fsio.rs` |
| No name leads out of its folder. | `fileshare-core`, `manifest.rs` |
| No path of a module's leads out of the folders it was given. | `fileshare-daemon`, `module_host/files.rs` |
| The permission for the internet leads to nothing at home, whatever addresses things there have, and without it nobody outside hears of anything. | `fileshare-daemon`, `module_host/wasm.rs` and `desk.rs` |

## The transfer engine: every state of two devices

`fileshare-core`, `engine/ideal.rs` connects two real nodes and goes through
every state they can get into. It delivers each message or loses it with the
connection, lets time pass, presses the buttons on both sides, and turns
devices off before and after everything they save, also while they start again.
What should be so is said without looking at how the engine does it.

In every state:

* Nothing arrives without a yes, after a no, twice, or other than it was sent.
* A no stays a no, and what the user took off the list stays off.
* Nobody takes a transfer for completed that isn't.

And once nobody does anything any more, and the devices have said what they
wanted to:

* Everything the user said yes to is there, unless one of the two said no,
  paused it, or its files are gone. It never just stands still.
* Both agree on how it ended, which files are there, and who paused it.
* No parts of files are left lying around.

| Goes through | States |
| --- | --- |
| Accept, decline, cancel, remove, on both sides, with crashes | 4,595 |
| Pause and resume on both sides, metered networks, with crashes | 48,612 |
| Files that disappear and come back, retry, with crashes | 25,669 |
| Two files, of which some can fail or not be wanted | 14,038 |
| A file of two chunks and a full disk | 17,746 |
| An empty file | 869 |
| The same over two connections at once, where one's messages overtake the other's | 174,600 |

Limits: one transfer of one or two files. Users do something only while no more
than two messages of either side are on their way, or one with two connections.
A test also goes through a transfer that comes through the mailbox, with a
crash at every write.

## Modules that come and go: every state

`fileshare-daemon`, `module_host/ideal.rs` does the same with the part that
installs, updates and removes modules. It publishes versions, does what the
user can do, and has the power go out before every single step on the disk,
again while FileShare starts, or has one of these steps fail. In every state:

* A module can do only what the user said yes to, for that module from that
  place, or everything if they trust it. What another one has stored it gets
  only if they knew.
* What the user says yes to is what they were shown, and it's done all at once
  or not at all, for all modules it needs.
* Nothing changes by itself, except to a newer version from the same place
  that wants nothing more. If there's one that can be installed, it is, or the
  user knows of it.
* What a module needs is there, in a version that will do.
* After a removal nothing is left of a module: no files, and no permission if
  it comes again.
* FileShare knows of modules exactly what's on the disk.

| Goes through | States |
| --- | --- |
| One module in three versions, and one from somebody else that says it's the same; trust | 7,100 |
| Two, of which one needs newer versions of the other, that want more; or older ones | 9,100 |
| Two, of which one comes to need the other, which is also there from somebody else | 3,400 |

Limits: at most one step fails until FileShare starts again, though the power
can go out any time, and in the last row the steps don't fail one by one before
something else happens. One thing is done at a time, as in FileShare. The
modules' programs don't run in it.

## The server: every state

`fileshare-rendezvous`, `server/ideal.rs` does it with the server that devices
find and reach each other through, and that relays between them. A device with
two connections, another one, and a stranger do all they can, in every order.
What they're told and what the server keeps is compared with what
`docs/RENDEZVOUS.md` says. In every state:

* What a device says about itself is what others find, for as long as it's true.
  Nobody else can say it.
* A code leads to the device that has it and to no other, until it gives it
  back or is gone. It can always take it back after it lost its connection.
  Nobody can look for codes that aren't there more often than they may.
* What goes into a channel comes out at its other end, in order and before
  that's told it's closed, and nowhere else. Nothing goes through before the
  other one accepted it, or after it's closed.
* Only who may relays, now and not once, and who should pay does, for every
  byte and for no other.
* Only who it's for reads or deletes what's in a mailbox. It says who it's
  from, and it's gone when it should be.
* Nothing is left of who's gone, and what's counted is what's there. No address
  can use up what's there for all.

| Goes through | States | Steps after they connected |
| --- | --- | --- |
| Channels, with quotas over the end of a day and a month | 133,000 | 6 |
| Passes that end or are replaced, those of others, and what an operator allows | 48,900 | 6 |
| Records and codes, also with hardly any room | 51,300 | 5 and 7 |
| Mailboxes, also with hardly any room | 116,000 | 6 |

A message is handled in one piece, so an order of messages is all there is to
devices that do things at the same time. What isn't, and what doesn't fit, has
tests of its own: data that has to wait, a device that doesn't read, or gets
too much to read, and one that's gone without a word. Another shows every kind
of login to every kind of server.

Limits: anyone can make up any number of devices. From enough addresses they
can still fill a mailbox, what the server has room for, or the channels another
device may have.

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
* That it always finishes with modules: one can always make a transfer fail.
* More than one transfer at a time, relays, dedup and compression are only
  tested, not gone through in every order.
