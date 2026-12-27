# What's proven

Four kinds of proof, each for what it's good at. `formal/check.sh` runs all but
the last, and so do the checks for every version, except that they look at each
set of the engine's states for 90 seconds only: all of them take days. A short
part of it, and the tests listed here, go with every change.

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
| A device is found if any way to find devices finds it, whatever the others answer, and nothing else passes for it: any three ways, each doing one of seven things. | `fileshare-core`, `discovery.rs` |
| What's received never overwrites anything, however much arrives at once and whatever it's called. | `fileshare-core`, `engine/fsio.rs` |
| No name leads out of its folder. | `fileshare-core`, `manifest.rs` |
| What one device can say to another, the other one takes: every message at each of its limits, and a text of any length and script, which is cut where it has to be. | `fileshare-core`, `wire.rs` |
| Who counts as the same person, whose files are taken without asking, and which way files go to them: every order of what the user can do with three contacts, of which some come from modules. | `fileshare-daemon`, `people.rs` |
| Who's in which group, and who may share there, whoever says what and in whatever order it arrives: every state of three devices whose users do two things, or of two who do three, with up to three notes on the way: one makes a group, changes it, leaves or forgets it, also if a month goes by in between. | `fileshare-daemon`, `groups/book.rs` |
| What's saved about chunks reads back as the same. | `fileshare-core`, `store.rs` |
| Where making oneself known fails, it's done again soon, and the last that's said is the latest: however often it fails, and whenever there's something new to say. | `fileshare-core`, `discovery.rs` |
| A relay that slows a transfer down, or keeps everything to itself from some point on, in one direction or both, stops nothing as long as another one works: silent or slow at 15 places from the first bytes of the handshake on, or hung up at 10. Nor does it cost more than a few connections, and a direct path gets its place however many relays there are. | `fileshare-core`, `tests/paths.rs` |
| Someone in a group who says what isn't so, takes it back, or asks without end costs the others up to 40 seconds, and an upload of three times the size and 16 MiB at most. | `fileshare-core`, `tests/shares/liars.rs` |
| Whatever happens to several transfers at once between three devices, all that was said yes to is there in the end, once and as it was sent, and what was said no to isn't. Nothing is left over, nothing stands still for 25 seconds, no more is sent than the limits allow, and what's counted of what's asked for and here is so. Started anew, cut off, paused, limited, cancelled, sent again or on a metered network, also while it's being prepared, on disks and with modules that take their time and with an older version: 60 times in a random order. `FILESHARE_CHAOS_RUNS=n` tries more than three of them. | `fileshare-core`, `engine/chaos.rs` |
| Everyone has the contacts they made and no others, only files they want are taken, and nothing comes from whom they blocked, whichever of their identities it was and however often FileShare starts: three devices through a server, whose users do 40 things in a random order. `FILESHARE_CHAOS_RUNS=n` tries more than two of them. | `fileshare-daemon`, `tests/people.rs` |
| Nobody keeps others out with connections that don't say whose they are: eight of them from three addresses, in every order. | `fileshare-core`, `transport.rs` |
| No list of files, true or not, makes a device keep more than it has memory for. Too many files are refused when they're picked, with the reason. | `fileshare-core`, `manifest.rs` and `engine/ideal/liar.rs` |
| Whatever happens to the list of devices on disk, FileShare starts, forgets none that can still be read, and keeps the rest: every byte changed, and the file cut off after each. | `fileshare-core`, `store.rs` |
| What a device says about itself reaches others by every way to find devices, however long its name is and however many addresses it has, with the most useful of these where not all fit. Nothing that was changed on the way is taken: every single bit, and cut off after every byte. | `fileshare-discovery`, `tests/every_way.rs`; `fileshare-bluetooth`, `ble.rs` |
| On the local network a device answers for itself when it's asked, whoever else asks for what, and what it remembers of others is what they said last, in limited room: every order of five or six things it can hear. | `fileshare-discovery`, `lan.rs` |
| A signed message to or from a server that relays or tells addresses counts only as it was signed: every single bit changed. What a device says about how to reach it directly the other one understands, however many addresses it has. | `fileshare-nat`, `tests/stun_codec.rs` and `ice/signal.rs` |
| Nobody passes for a contact by their name: of two who are called the same, the one the user is less sure of is marked with the start of their ID wherever they show, whoever came first. What the user called someone stays, and a name that's typed never leads to someone else who's called that. Every pair of how two can be known, also through a module. | `fileshare-core`, `engine/names.rs` and `tests/engine.rs`; `fileshare-daemon`, `people.rs` |
| Someone who offers files and takes them back without end fills neither the memory, the disk nor the screen, and one who never stops talking keeps nobody else from being heard. | `fileshare-core`, `engine/ideal/liar.rs` and `transport.rs`; `fileshare-daemon`, `notify.rs` |
| Whoever is let into someone else's group later isn't sent anything by its people before they were told. | `fileshare-daemon`, `groups/book.rs` |
| A code to scan says what it was made of, whatever the device is called. | `fileshare-ipc`, `qr.rs` |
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
* What an app shows is what's so. At most it doesn't know yet how much of it is
  there by now.

And once nobody does anything any more, and the devices have said what they
wanted to, in whatever order that happens:

* Everything the user said yes to is there, unless one of the two said no,
  paused it, or its files are gone. It never just stands still.
* Both agree on how it ended, which files are there, and who paused it.
* No parts of files are left lying around.
* The apps show all there is to show.

In between, what the engine remembers to be quick is what it would find by
looking, and there's nothing left to save of a file that's in its place.

Two states count as the same if all that decides what comes next is. That's
checked, too: where two ways lead to the same state, now and then something is
done after both, and has to lead to the same again.

| Goes through | States |
| --- | --- |
| Accept, decline, cancel, remove, on both sides, with crashes | 5,424 |
| Pause and resume on both sides, metered networks, with crashes | 56,871 |
| Files that disappear and come back, retry, with crashes | 28,351 |
| Two files, of which some can fail or not be wanted | 24,263 |
| A file of two chunks and a full disk | 19,377 |
| An empty file | 869 |
| The same over two connections at once, where one's messages overtake the other's | 174,600 |
| Two files over two connections, and cancelling | 49,193 |
| Several files on a disk that fails, is full, says only once that it lost something, or loses what wasn't safe yet when the power goes | not all yet |
| Something else at any place in the middle of what the disk does: cancelling, pausing, resuming, the next thing the disk does, a message and all that comes of it, a lost connection, also while the disk fails or is pulled out. For what comes in the middle of looking for files that moved, or that were on a drive the user goes on without, each place on its own | not all yet: 635,000 |
| Two files that don't fit into one offer, so that one follows the other: all of the first row, with crashes | PARTS1 |
| The same with pauses, files that disappear, and two connections | PARTS2 |

Limits: one transfer of one or two files. Users do something only while no more
than two messages of either side are on their way, or one with two connections.
Tests also go through what comes before and beside that, with a crash at every
write: the sender getting the files ready, which it then either offers or has
never heard of, and a transfer that comes through the mailbox.

## Several who share: every state of three devices

`engine/ideal/shared.rs` has a sender and two who get the same from it, and pass
on to each other what they have. Besides what's above, each can crash, lose any
of its connections, pause, cancel, and leave the group or come back. The sender
can go for good. One of the two may say what isn't so (what it has, what it
wants, that it's gone, another chunk or list, that a file failed), or send
nothing of what it promised. In every state:

* Nothing arrives that wasn't sent, or without a yes.
* Nobody is given up on because of what one of the others does.

And in the end:

* Who said yes has everything, and the sender knows.
* If the sender is gone, and both are honest, both have the same.
* Nobody keeps anything for the others that they don't need any more.

There are more of these states than can be gone through, so for now each way it
can go wrong only gets a set time. A test sees to someone who isn't among those
who were sent the files: they get nothing, whatever they ask for.

## A device that says anything

`engine/ideal/liar.rs` puts one of the two devices in the hands of someone who
follows no rules. It says everything there is to say, true or not, about its own
transfer, about others and about none, in any order, and with numbers beyond all
there is, mixed with all that the user of the other device can do. In every
state:

* What the user has is what they said yes to, as it was offered. Nothing is
  written before.
* It gets only what the user sent it, only the files it said yes to, and only
  while the user lets it.
* Transfers with others go on as if it weren't there. It can't even find out
  that there are any.
* Nothing it says makes the device stop, wait, keep more than a few pieces for
  it, or say much for little.
* What the user decided stays decided.

| Goes through | States | Things said or done in them |
| --- | --- | --- |
| It offers a file in two chunks of the same length, and a small one | 32,520 | 13.8 million |
| The same with chunks of any length, and pauses | 137,925 | 57.7 million |
| It's offered some | 15,965 | 6.5 million |

Other tests see to what only shows in large numbers: a peer that asks for a lot
and never reads, more hashes than are asked for at once, and crowds of
strangers, who can neither use up the room there is nor keep anyone out that
the user knows.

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
  from, and it's gone when it should be. What comes in pieces is there once all
  of them are, in place of what its sender left there under the same number and
  of nothing else.
* Nothing is left of who's gone, and what's counted is what's there. No address
  can use up what's there for all.

| Goes through | States | Steps after they connected |
| --- | --- | --- |
| Channels, with quotas over the end of a day and a month | 177,800 | 6 |
| Passes that end or are replaced, those of others, and what an operator allows | 48,900 | 6 |
| Records and codes, also with hardly any room | 124,300 | 5 and 7 |
| Mailboxes, also with hardly any room | 144,000 | 6 |

A message is handled in one piece, so an order of messages is all there is to
devices that do things at the same time. What isn't, and what doesn't fit, has
tests of its own: data that has to wait, a device that doesn't read, or gets
too much to read, and one that's gone without a word. Another shows every kind
of login to every kind of server.

Limits: anyone can make up any number of devices. From enough addresses they
can still fill a mailbox, what the server has room for, or the channels to
another device, of which each address keeps an equal share.

## The server for direct connections: every state

`fileshare-nat`, `turn/server/ideal.rs` does the same with the server that
relays between devices that don't find a direct way (TURN). Two clients ask for
all it can do, in every order, also with a wrong password, someone else's, or a
login that was meant for another client or is an hour old, while time passes. It
relays to and from those only that the client asked for, for as long as it did,
and does nothing for anyone without a login. That's 32,988 states and 230,979
requests, up to seven of them in a row.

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
* Relays, compression and what modules do to chunks are only tested, not gone
  through in every order. Neither are more than two transfers at a time: those
  only in many random ones.
