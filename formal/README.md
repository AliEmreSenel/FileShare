# What's proven

Of the code itself, never of a description of it. `formal/check.sh` proves all of
it, and so do the checks for every version. What isn't here is only tested.

[Kani](https://model-checking.github.io/kani/) takes the real functions and tries
every input there is, within the limits given here. Most of this is proven **by
induction**: from *any* valid state, whatever happens next, the state after it is
valid too. So nothing ever leads anywhere else, however long it goes on and in
whatever order things happen.

## A whole transfer

`fileshare-core`, `engine/whole.rs`. From any valid state of a transfer, each of
these leads to a valid one:

* anything the other side or someone else sends, asked for or not, once or twice, late
  or never: what files are made of, that some are gone, pieces, pieces to be changed back
* a connection ends, whenever that is
* something is asked for, looked for here, found or not
* the disk writes, saves and moves, fails to, is full, or isn't there any more
* the list of files can't be read, at any time
* FileShare ends, at any time, and starts again with what was saved
* its user or FileShare itself says yes, also before all of the list is here; more of the list
  comes, and all of it is here, safe or not
* someone answers late, whatever they were asked before it was cancelled, ended, or started over
* the user pauses, goes on, wants other files, tries again, or goes on without some

That's done for one file and one byte of it that nothing is said of, so it holds
for all of them. A state is valid if, among other things:

* a byte that's missing is asked about, or will be, or it's known which piece it's in,
  and that piece is really on its way, looked for or being written
* what's safe is here, what's to be made safe is here, and a file only gets its place,
  or is said to have it, once every byte of it is here and saved
* a file is never moved while someone looks for it, and it's looked for after a crash
* a file that's all here gets its place, unless the user left it out

| So | Where |
| --- | --- |
| It's only complete if every wanted file has its place, and every byte of it is there for good | `it_is_settled` |
| As long as something is missing, there's something to do: something is on its way, or is asked for next, or it waits for a reason that's shown | `something_is_left_to_do`, `it_asks_about_files`, `engine/paths.rs`, `engine/line.rs` |
| Whatever isn't over goes on: something is under way, or the loop does the next step when it's time, or it waits for the user or the other side and says so | `someone_wakes_it`, `engine/deal.rs` |
| Nothing of its files is asked for before someone said yes, or after it's over, whatever the other side says, and also after a restart. What the user left out isn't asked for either. Only the rest of the list comes before a yes, from devices that the user knows | `nothing_comes_without_a_yes`, `what_is_asked_about_fits` |
| Whatever worked takes nothing back: a byte only gets further, until its file is in its place. Only what failed is done again | `check_on` in most steps |
| Whatever worked gets it further: what's asked about and answered is looked for or waits for its turn, then comes, is written, saved, and put in its place. Whatever has the same content comes with it, or instead | `it_is_known_what_they_are`, `it_is_found`, `it_is_asked_for`, `it_comes`, `it_is_written`, `it_is_safe`, `it_is_moved`, `engine/pieces.rs` |
| If all that's left can't be had now, it waits, and says why | `it_waits_for_what_cannot_be_had` |
| As long as pages of the list are missing, the next one is on its way on an open connection, or asked for again, elsewhere if it's late. Each one that comes leaves one less | `engine/take.rs`, `pages` |
| Whatever comes after a transfer is over changes nothing of what's here of it. Only a file that was on its way gets its place, and it's deleted if its user wanted that | `nothing_is_…_once_it_is_over`, `it_gets_its_place_once_it_is_over` |
| What's made safe is what was there when that began, not what comes meanwhile, nor what someone was still at when FileShare ended | `what_came_meanwhile_is_not_safe_yet`, `what_is_made_safe_stays_first_…`, `fileshare_ends` |
| Nothing is said of a file that isn't in the list yet, whatever is done with others. Then it's asked about like any other | `it_stays_unknown_if_…`, `it_comes_into_the_list` |
| If several are written or made safe together and the first fails, the others are taken as if they were alone | `it_is_written_after_…`, `it_is_safe_after_…` |

### Two devices, or more

| Proven | Where |
| --- | --- |
| Sender and receiver may do anything at any time (pause, resume, accept, cancel, start again, lose the connection), and messages may come late, twice, or in another order. Files move only if both want that and nobody waits. Once they're connected, both know the same after three messages, and nobody waits for ever for something that's over | `engine/rules.rs` |
| One set back to an older state, as from a backup, catches up. Whatever the other one says, also against all rules, changes only what's known of that one, and it can always be ended here | same |
| However many devices send the same to each other: one that promises something and doesn't send it is waited for once at most, and in the end the sender is asked | `engine/shares.rs` |
| Whatever is asked of a sender, also beyond the end or for somebody else's transfer: only what's sent to that device, and not left out, is read, from where it is in its file. Each piece and page asked for gets one answer, or it's over, or it's tried again. What's asked for over another connection is taken back from the first, and that's said there | `engine/give.rs` |
| Files that can't be read are held once each, with the reason, and looked for again as long as there are any. Once one can be read again, the receiver is told to ask again | `engine/give.rs` |
| What several are sent is only passed on if it's here, and only while everybody agrees, also if that ends while it's read | `engine/shares.rs` |
| Whatever one of a group says, or if they send something else or are gone: only what was asked of them is asked for again, of someone else. What's here, and what the user and the sender said, stays | `another_does_not_have_it`, `another_is_gone`, `others_send_something_else` |

A receiver takes anything from anyone, as the steps above do. So with any number of
devices, honest or not, each of them stays in a valid state.

### Why both end with the same files

No proof says that by itself, since it takes any number of steps. It follows from the others, for
two honest devices, if from some time on:

- nobody changes their mind, it was accepted, nobody has it paused, and no metered network holds it
  back;
- files, modules and disks work and stay as they are, and whatever was begun ends;
- their versions understand each other (if they don't, a transfer waits as if they weren't
  connected: `engine/apart.rs`);
- whenever one looks for the other they're connected, and each connection lasts until something that
  was asked for over it has come whole.

1. **Nothing leads out of a valid state.** It begins in one (`it_begins`, `it_is_accepted`,
   `it_starts`), and whatever happens leads from one to another (`engine/whole.rs`,
   `whatever_happens`). That's all that can happen: see the list below.
2. **Both know what the other one wants.** As long as it isn't over for either, one of them looks for
   the other, unless both wait and know that (`one_of_them_looks_for_the_other`). Once they're
   connected and the receiver has heard of it, three messages are enough. Then both say that it's
   over, with the same end, or that it runs, or who waits for what
   (`after_three_messages_both_know_the_same`). If it's over for one of them only, that one looks for
   the other for a week. After that it's said the next time they're connected.
3. **If it runs and something is missing, something is under way or is next**
   (`something_is_left_to_do`, `it_never_stands_still`), and the loop does that when it's time
   (`someone_wakes_it`, and for the sender `a_sender_is_woken_or_was_heard`).
4. **What's asked for comes, or is asked for again.** It's noted with the connection it was asked over
   (`what_is_asked_for_is_noted`, `what_is_asked_about_is_noted`, `the_next_page_is_asked_for`).
   There it's answered, or taken back and that's said (`engine/asked.rs`, `each_piece_has_an_answer`,
   `a_page_has_an_answer`, `what_was_asked_for_is_cut`, `what_is_taken_back_is_said`), or the
   connection ends, or it's given up since nothing comes over that one while another one works. What
   files are made of may be answered with "not now": then it's asked again, or without knowing that.
   Each of these ends the wait for it (`requests` in `engine/take.rs`). An answer that comes too late
   counts all the same: whatever arrives whole and is missing is taken, noted or not
   (`it_comes`, `both_send_it`).
5. **Then it's further than before.** For each byte there are eight steps: it's asked what it's part
   of, that's looked for here, it waits for its turn, it's asked for, written, here, safe, and in its
   place. What comes gets it to the next one at least, and there's room for what was asked for, unless
   a module makes it more than half as long again (`what_was_asked_for_has_room`). Of the list a page
   less is missing (`a_page_comes`). What failed or was given up leads back, but never from what's
   here. Failing is over by now, and over each connection something comes whole, which is one step
   less for good. So it can't go on for ever.
6. **In the end nothing is missing.** Then it says that it's complete, and that's so
   (`it_is_settled`), and by 2. both say it. Or the sender can't read what's missing: then both say
   that it waits, and why (`it_waits_for_what_cannot_be_had`), and 256 of its files are looked for
   again within about a minute (`it_is_looked_at_again_soon`), and then the next ones. Those that
   aren't where they were any more, and won't be, are left to its user. A file that opens and can't be
   read all the same is tried again less and less often, every 16 seconds at last, and it says that it
   runs for a moment each time. Or it can't be saved here under its name, or was something else three
   times: then it waits for one of the users, a newer word of the sender or a new connection, and says
   why.

With others who are sent the same, 4. holds too. What one of them doesn't send in time is given up and
asked for elsewhere, and in the last round of the sender (`a_promise_counts_once`,
`the_sender_is_asked_in_the_end`, `all_of_it_is_asked_for_in_its_round`). That the rounds get there is
tested, not proven. Whoever isn't honest can keep their own transfer waiting, or send what's wrong.
That's noticed and never counts (`it_is_something_else`), and nobody else's waits for it
(`each_line_has_its_turn`).

That nothing else changes a transfer was found by reading: every function that changes what a valid
state is about, and what shows that it leads to another one.

| Changed by | Shown by |
| --- | --- |
| `Transfer::{new, read, restore}`, `Get::new` | `it_begins`, `it_starts_again` |
| `accepts`, `choose` | `it_is_accepted`, `others_are_wanted` |
| `on_list`, `hears_page`, `is_listed`, `has_list` | `a_page_comes`, `more_of_its_list_comes`, `it_comes_into_the_list`, `all_of_its_list_is_here` |
| `learns`, `asks_about_next`, `next_region`, `next_window` | `it_asks_about_files`, `what_is_asked_about_is_noted`, `what_nobody_answers_is_asked_elsewhere` |
| `knows`, `known`, `asks_later`, `unseek` | `it_is_known_…`, `it_is_told_…` |
| `not_these`, `hold`, `unhold`, `leave`, `leave_held`, `tries_all` | `some_are_gone`, `it_goes_on_without_some`, `all_is_tried_again` |
| `finds`, `not_here` | `it_is_found…`, `it_is_not_found_here` |
| `asks_for`, `ask`, `rescue` | `it_is_asked_for`, `what_is_late_is_asked_for_elsewhere` |
| `comes`, `expects`, `expects_one`, `places`, `comes_packed`, `stays_packed` | `it_comes…`, `another_sends_it`, `something_comes_packed`, `it_stays_packed` |
| `comes_not`, `hears_without`, `they_lost`, and `nothing_comes` for `lanes`, `brings_nothing` and `gone` | `it_does_not_come`, `two_do_not_come`, `a_session_ends`, `another_…` |
| `wrote`, `notes`, `not_written`, `is_wrong` | `it_is_written…`, `it_is_something_else`, `it_cannot_be_written`, `its_folder_is_not_there`, `it_comes_too_late_to_be_written` |
| `starts_keeping`, `unsafe_ones`, `kept`, `lose` | `it_is_made_safe`, `it_is_safe…`, `some_of_it_is_lost…`, `it_cannot_be_made_safe`, `what_came_meanwhile_is_not_safe_yet` |
| `give_places`, `moved`, `has_place`, `has_no_place`, `placed`, `not_saved` | `it_is_being_moved`, `it_is_moved`, `it_cannot_be_moved`, `it_cannot_be_noted_where_it_goes`, `it_gets_its_place_once_it_is_over` |
| `looks`, `looked`, `found`, `lose_files`, `closes`, `lost_track`, `starts_over` | `it_is_looked_for…`, `it_is_looked_at`, `it_cannot_be_looked_at`, `it_starts_over`, and every step in which the list fails |
| `stops`, `nothing_waits`, `rests` | `it_stops…`, `it_rests` |
| `settles`, `cancels`, `ends`, `let_go`, `close` | `it_is_settled`, `its_user_ends_it`, `it_ends_by_itself`, `it_is_let_go`, `fileshare_ends` |
| `Pieces::…`, `Ranges::…` | in the steps above, and the real ones in `engine/pieces.rs` and `engine/ranges.rs` |

That `is_listed`, `give_places` and `moved` do what their steps do was found by reading, too: they also
ask the disk for something.

**FileShare may start again at any time, with what was saved last.** That's a valid state too
(`it_starts_again`), and what counts as safe in it is on the disk: whatever was, still is
(`engine/staged.rs`). So is the list that says which file that belongs to, as it's synced before.
If someone deleted what's safe, that's saved before anything comes again, as every step shows for the
byte that it's about ("what isn't safe any more is saved as that before it comes again").

**What's written stays as it was written.** A piece that's being written may not be wanted any more,
and the same place be asked about again. Every step shows that the next one for that place has a later
turn then. Nothing begins to be written after something of a later turn, and that waits for all that's
older (`Staging::in_turn` in `engine/staged.rs`, tested with an older one that takes long).

### What it stands on

The proof of a whole transfer takes sets of bytes, the pieces, and which part is
next as what's known of them, or it would never end. That's proven of the real ones
first, and then that they do nothing but what the proof takes for granted
(`…_is_known`).

| Proven | Limits | Where |
| --- | --- | --- |
| Which bytes and files are here, wanted, or left out: what's put in is in, what's taken out isn't, nothing else changes, and what comes next is the first there is | Sets with up to two separate parts, as nothing looks further than the next one | `engine/ranges.rs` |
| The first file or part that's in none of several sets is found, and none before it is passed over | Up to seven sets with one part each | `engine/ranges.rs` |
| The list of files stays whole: a page that someone sends is added, or nothing changes, also if the disk fails halfway, and then it's taken the next time. A saved list that was cut is noticed, and one that wasn't saved goes on after its last whole page | Pages of up to two files, saved lists of two pages | `engine/list.rs` |
| Every file is found by its number and by any byte of it, and each begins where the one before it ends. Whenever the list can be read, it says the same | Lists of up to three pages with up to two files each, of any size | `engine/list.rs` |
| Whatever a file is called, it's put in its folder, on every system. No two files of a list have the same place, and none is where another one has its folder, also if folders get new names | Names of up to 6 letters and paths of up to 5, of ASCII. New names of one letter | `manifest.rs`, `engine/list.rs` |
| Every piece that's known and not here is in one state. Of those with the same content one comes, and whoever waits for it gets it too, or one of those that wait comes instead | Any state of up to two pieces, and one more | `engine/pieces.rs` |
| Every part of a large file is asked about unless it's here, and none twice | Files of up to two parts of 16 MiB | `engine/get.rs` |
| It's known of each file how much of it there has to be: up to its last byte that's here | Up to two files and bytes | `engine/get.rs` |
| Wherever a file may be cut, its chunks are all of it: none is empty or too long, and only the last is shorter than the shortest | Files of 12 bytes, 4 places to cut, chunks of 2 to 5 bytes | `cdc.rs` |
| What's asked for is asked on a connection that answers, and what's stuck goes to another one | Up to three connections of any speed, with anything on its way | `engine/paths.rs` |
| Whatever is noted as asked for was asked for on that connection, once. Whatever ends for it (an answer, a no, a connection that's gone, starting over) takes it out, and nothing else does | Two connections, for any one piece and part of the list, with up to two noted and two new ones at once | `engine/take.rs`, `requests`; `engine/shares.rs` |
| If a piece was asked for on two connections and both answer, in any order, it's written, or asked for again | Two connections | `both_say_no`, `who_is_late_sends_it`, `who_is_asked_last_sends_it`, `both_send_it` |
| What's asked for, or waits for a slow disk or module, is never more than there's room for. Whatever a sender sends, also unasked or longer than asked for: what's kept is never more than half as much again, and two messages of each transfer | Any sizes, and any number of transfers | `engine/line.rs` |
| If there's no room for all that came, what stays is what was asked for, once each, with its own bytes | Two pieces, of two bytes and one | `engine/take.rs` |
| What's asked about, what's said of it, and what's sent together is never more than the other side takes | Up to three pieces that wait to go together | `engine/get.rs`, `cdc.rs`, `engine/give.rs` |

### What waits, and limits

| Proven | Limits | Where |
| --- | --- | --- |
| What's asked for is sent once or taken back, never lost and never twice. Transfers take turns, and one that has to wait holds up no other | Up to three lines of up to three requests | `engine/asked.rs` |
| Over any time no more goes than the limit allows, what's saved up at most, and what's on its way. Nothing is rounded, and a changed limit counts from then on. Relays and TURN count with the same | Small amounts, and some limits where it's multiplied or divided | `engine/limits.rs` |

### The disk

Whenever the computer stops, and whichever of the system's calls fails. What was written is only
taken for being there after that if it was synced, and a file's name only if its folder was.

| Proven | Limits | Where |
| --- | --- | --- |
| A saved record is the old or the new one, and all of it | Any state of its folders | `store.rs` |
| A file that gets its place is always in one of the two, also on its way to another disk, and only whole under its last name. What anyone else has there stays, whenever they put it there | One file at a time. A disk that can neither rename safely nor give a file two names is only looked at just before, and nothing is moved if that can't be done | `engine/fsio.rs`, `engine/take.rs` |
| No two files are given the same name, nor names that differ only in capitals | Up to two others that have a name | `engine/fsio.rs` |
| What's said to be safe is on the disk, and there by its name | One file, or two at once on one file system | `engine/staged.rs` |
| What's received is written to its own file, where it belongs in that one, and only if it's what was sent | Up to three pieces at once, each for up to two files | `engine/line.rs`, `engine/take.rs`, `engine/staged.rs` |

## Modules

Whatever a module does, or the lack of one on either side, reaches a transfer only as
one of the steps above. So they hold with a module on one device, on both, or on
none:

* One that **connects** devices brings messages, late or not at all, or a connection that
  ends. If only one side has it, there's none. That nobody changes what it brings is what
  the encryption is for.
* One that **finds** devices says where one might be. Who answers there has to
  be that device: that's checked with its key.
* One that **changes** pieces gives something back, or fails, or never answers. What it
  gives is checked like everything else. If the other side lacks it, it isn't used, or the transfer
  waits and says for which.

What each does by itself:

| Module | Proven | Where |
| --- | --- | --- |
| Groups | From any state of the one who made the group and of a member, whatever is lost, late, or comes twice: both stay in a valid one, and know the same in the end, also after a backup of either. Nobody else can say yes for someone | `fileshare-daemon`, `groups/rules.rs` |
| Relays | Whatever is opened, taken and closed: a channel is between the same two connections until it's closed, and what goes in at one end comes out at the other one only | `fileshare-rendezvous`, `channels.rs` |
| Relays | What's written into a link comes out of the one it was opened with, in order and without a gap, or whoever has it hears that it ended. Whoever dials is told if it's refused. Two clients and the relay between them, with any two channels: what's on its way, and which message follows which call, is written down in the proof | `fileshare-rendezvous`, `links.rs`, `channels.rs` |
| Relays | One that's known to be another is never taken for the one asked for. One that's wanted, used, or was just taken isn't closed for another, and what nobody uses ends. Up to three relays | `fileshare-rendezvous`, `book.rs` |
| Relays, Bluetooth LE | However it's cut, what's read is what was sent, in order, and it only ends after all of it | `fileshare-rendezvous`, `client.rs`; `fileshare-bluetooth`, `l2cap.rs` |
| Finding devices | In whatever order records of a device are found, the newest counts and its addresses come first. Older ones only fill up what's left, the oldest last. Up to three records | `fileshare-core`, `discovery.rs` |
| BitTorrent, IPFS, Nostr | Whoever looks for a device tries a name under which it said last where it is, also when a week ends, and doesn't take that for too old. That's if the clocks' difference and the time since then are 15 hours at most together | `fileshare-core`, `hidden.rs` |
| Local network | Whatever is said there, and wherever the clock is put: whoever is shown was heard of a moment ago, or mDNS has them and they were heard of within the hour. After a goodbye they go. There are never more than allowed | `fileshare-discovery`, `lan.rs` |
| Bluetooth LE | Whoever is shown was read within the last minutes, with the newest they said. Nobody who is there has to go for another | `fileshare-bluetooth`, `ble.rs` |
| TURN server | Whatever is asked for, and whenever: something is only carried to and from whom the client allowed, as long as it's allowed, and never to the server itself, unless private addresses are. Nobody has more than they may. Up to three clients with three permissions and channels | `fileshare-nat`, `turn/table.rs` |
| TURN client | However many answers are lost, and however long the computer slept: what the server may have forgotten isn't used, and there's time to renew it | `fileshare-nat`, `turn/client.rs` |
| QUIC, ICE | They share a port. What one side sends to get through a router, or to connect, gets to the part of the other that it's for, and never to another one | `fileshare-nat`, `datagram.rs` |
| ICE | Anything that anyone sends there is read without a crash, and the address one side writes is the one the other reads | `fileshare-nat`, `stun/codec.rs` |
| Bluetooth, sending to other devices | A file arrives whole or not at all, and is only said to have arrived if it did. Anything the other side sends is read without a crash, and never more is kept than was allowed | `fileshare-bluetooth`, `obex.rs` |
| Changing pieces, compression too | What modules did to a piece is undone last one first, and it's what it was, however many there are. If one is another one by then, the hash or the length shows it, and it's named | `fileshare-core`, `engine/change.rs` |
| Changing pieces | Whatever modules come, go or fail on either side, and whenever: pieces are only changed by what both have, as far as each knows, or that's about to be agreed on anew. If one is missing, the transfer waits, says why, and tries again | `fileshare-core`, `engine/change.rs` |
| Compression, and parts that are here already | What they give is taken, or fails, in a valid state: `something_comes_packed`, `it_stays_packed`, `it_is_found`, `it_is_not_found_here` | `fileshare-core`, `engine/whole.rs` |

TCP, WebRTC and the server have no rules of their own, nor have BitTorrent, IPFS and
Nostr beyond what's said above. That they connect and find devices is tested.

## Someone in between

That nobody on the way can read or change anything, relays included, is what
[Noise](https://noiseprotocol.org) promises for its pattern XX, which others have
[analysed](https://noiseexplorer.com/patterns/XX/). FileShare adds its own signatures to it, and what both sides had said before
it began, each for one purpose, one connection or one login (`id.rs`). There's nothing in
that to prove without the cryptography: it's a check that's made or isn't. So it's tested,
with real connections and someone in between who changes, repeats, leaves out and makes up
what's said (`fileshare-netsim`, `malicious.rs`; `crypto.rs`; `fileshare-rendezvous`,
`proto.rs`; for groups `fileshare-core`, `tests/shares/liars.rs`).

## Pairing with a code: ProVerif

`proverif/` has the older models, among them the only one of the handshake with
a pairing code. The checks don't run them.

## What isn't proven

* That nobody in between can read or change anything, or pass for another device: see above.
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
  more than 15 hours, less the time since it was last said (10 minutes at most, mostly). On the same network and at a server the clock is no matter.
* What happens when the disk loses what it had saved, or when two devices have
  the same key, because someone copied FileShare's folder.
* That it always finishes with modules: one can always keep a transfer waiting.
* What the proofs above take for granted:
  * That it gets further takes a sender that answers what it was asked, and cuts a file in the
    same way each time. One that doesn't can only keep it waiting.
  * Rust's own maps and sets work.
  * What was synced is on the disk, a rename is there after a crash as a whole or not at all,
    and a disk that lost something says so once. If a whole file system was synced, so are its
    folders. Nobody else writes into the folder for
    unfinished files. If someone deletes something there, it's only sent again.
  * Two pieces with the same BLAKE3 hash are the same, and a file that has the
    same size and time as before has the same content.
  * What's packed into a page of the list of files is what's unpacked from it, and a
    saved list was cut at most, not changed.
  * A folder that gets a new name gets one that nothing else has. That's tested
    (`engine/fsio.rs`).
  * Connections and queues keep what's in them in order. A relay's number for a channel is
    only used again, 2^31 channels later, once nothing is on its way for the last one.
  * Whatever creates an unfinished file is done with that before the file is moved.
  * Whatever is begun ends at some time, well or not: writing, saving, moving, and
    what a module was asked to do.
  * What's done with many files or parts one after the other is as many steps, so
    it's proven for any one of them.
  * No more than three files or parts of files are looked at for the same byte at once.
  * One transfer changes fewer than 2^64 times, and the other side doesn't say it heard more
    than was said. One that does only spoils its own transfer.
  * Locks work: who changes something under one waits for those who are still at it.
  * The clock of a device that made a group isn't behind what it said before it was set
    back to a backup.
* How a sender picks the transfer and the connection that a message is about, how the proven
  parts of an answer are joined, and pieces that a module other than compression changes
  before they're sent. What's wrong with those is noticed by the receiver, which is proven.
* That the engine's loop comes round to every transfer each half second, and that whoever is
  blocked has nothing going any more. The second is tested.
* How fast anything is: tested.
* That what the proven parts decide is done: reading, sending, and deleting what's left
  of a transfer. That's tested, also with everything happening at random (`engine/chaos.rs`).
* That groups are as fast as they can be, and that everybody gets all of it with
  the sender gone: the others only know what files are made of as far as the
  sender had said so.
