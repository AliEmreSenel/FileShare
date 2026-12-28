# Modules

FileShare is built from modules with one job each, so that a way to connect,
to find devices, to move files or to change them on their way can be added,
turned off or left out without touching the others.

Some are **built in**: compiled into FileShare. Others are
**added** by the user, on computers and phones. An added module is a
WebAssembly program that FileShare runs inside its own process, so one file
works on every system. It can reach only what the user allowed it. The same
code can be [compiled in](#compiling-one-in) instead. Modules can use each
other, and come [together](#working-together).

Each says what it is in the same way, its `Manifest`: an id, a type, what it
can do, its version, and the version of the interface it was made for.
`fsh module` and the app's settings list them all.

| Type | |
| --- | --- |
| `transfer` | Moves files to and from something that isn't FileShare |
| `transport` | Connects FileShare devices |
| `discovery` | Finds FileShare devices |
| `change` | Changes files that are sent or received, or spares sending them |
| `service` | Works in the background, for this device or for others |

| Capability | |
| --- | --- |
| `send` | Send files |
| `receive` | Receive files |
| `pause` | Pause transfers and go on later |
| `connect` | Connect FileShare devices |
| `discover` | Find FileShare devices |
| `prepare` | Change files before they're sent |
| `finish` | Change files that arrived |
| `pack` | Change files on their way to a device that has it too |
| `keep` | Keep parts of files, so that they aren't sent again |
| `methods` | Answer calls to methods of its own |

A module can have any of these, whatever its type. FileShare asks no more of
it than they take, and shows no button for the rest.

Added modules, those compiled in, and Bluetooth, which is built in, are all a
`fileshare_ipc::module::Guest`. They're shown, used and controlled the same
way.

## All modules

The built-in ones are in `crates/fileshare-daemon/src/modules/`, listed in
`mod.rs`. *On* is what a new installation has.

| Id | Name | Type | Can | Switch in the configuration | On |
| --- | --- | --- | --- | --- | --- |
| `bluetooth` | Bluetooth | transfer | send, receive, connect, discover | `bluetooth.receive`, `discovery.bluetooth` | yes, but receiving |
| `tcp` | TCP | transport | connect | `transports.tcp` | yes |
| `quic` | QUIC | transport | connect | `transports.quic` | yes |
| `ice` | ICE, through home routers; needs QUIC | transport | connect | `transports.ice` | yes |
| `webrtc` | WebRTC, for browsers | transport | connect | `transports.webrtc` | yes |
| `rendezvous` | Rendezvous servers | discovery | discover, connect | `discovery.rendezvous` | yes |
| `lan` | Local network | discovery | discover | `discovery.lan` | yes |
| `mainline` | BitTorrent DHT | discovery | discover | `discovery.mainline` | yes |
| `kad` | IPFS DHT | discovery | discover | `discovery.kad` | yes |
| `nostr` | Nostr | discovery | discover | `discovery.nostr` | yes |
| `zstd` | Compression | change | pack | `node.compress` | yes |
| `dedup` | Parts you have, also of what the same device sent before, copied instead of sent again | change | keep | `node.dedup` | yes |
| `relay` | Relays: through a server or another device, and for others if they're asked to (`relay.serve`) | service | connect | `transports.relay` | yes |
| `groups` | Groups: send to several people at once | service | methods | `node.groups` | yes |

These can be added:

| Id | Name | Type | Can | From |
| --- | --- | --- | --- | --- |
| `airdrop` | AirDrop | transfer | send, receive | `AliEmreSenel/FileShare-airdrop` |

## Using modules

In the app: *Settings → Modules → Add a module*. In a terminal:

```sh
fsh module install OWNER/NAME      # a GitHub project, https link, or file
fsh module list                    # what each reaches and can do
fsh module show ID                 # its type, version, permissions, functions
fsh module interface               # every function, type and permission
fsh module use ID ACTION [VALUE]   # on or off, or a line of text
fsh module call ID METHOD [JSON]   # one of its own methods
fsh module folders ID [FOLDER...]  # which it may use
fsh module trust ID on|off         # let it do anything
fsh module always ID on|off        # change all files, or only when picked
fsh module helper ID on|off        # set up or remove its part outside FileShare
fsh module update [ID]             # look for a newer version now, and install it
fsh module update-by-itself ID on  # from now on without being asked
fsh module remove ID
fsh send FILE --to ID://...
fsh send FILE --to SOMEONE --with ID --without ID
```

FileShare shows what a module wants to do and asks before anything in it
runs, once for the module and those it needs.

**Trust fully** is one switch for all permissions, for a module whose maker
you trust as you'd trust any program you install. What newer versions want is
allowed then too.

**Newer versions** of modules that came from the internet are looked for once
a day, unless the network is metered or `modules.update` is off. The
module's settings say when there's one. It's only installed without asking if
you let that module update by itself, and it wants no more than the one that's
here. A module that's transferring files isn't replaced.

**What you allowed counts for that maker's module.** Permissions, trust and
folders belong to a module from one place. If one with the same id comes from
another place, or from a file, which doesn't say who made it, you're asked for
everything again, and told that it can use what the first one has stored.

**All or nothing.** If FileShare ends while modules are installed, updated or
removed, all of that is done when it starts again, or none of it.

**A module's transfers are encrypted only as well as the other side
allows.** Something that isn't FileShare has none of FileShare's own
guarantees (`PROTOCOL.md`). That's why such transfers have no safety words,
and are only accepted automatically from contacts the user chose for it.

## A package

`NAME.tar.gz`, in the latest release of the GitHub project `OWNER/NAME`,
with the program `module.wasm` and `module.json` at the top:

```json
{
  "interface": "2.0",
  "id": "example",
  "type": "transfer",
  "name": "Example",
  "version": "1.0.0",
  "description": "Sends files to example devices.",
  "homepage": "https://github.com/someone/example",
  "capabilities": ["send", "receive"],
  "needs": ["local-network"]
}
```

`id` is lowercase letters, digits and dashes; transfers go to `<id>://...`.
`type` and `capabilities` are from the tables above.

| In `needs` | It may |
| --- | --- |
| `internet` | connect to public addresses, but not those of this device and others on its networks |
| `local-network` | connect to devices on the same networks and to private addresses, listen, and use multicast |
| `bluetooth` | advertise over Bluetooth LE |
| `fileshare` | see FileShare's devices and transfers, add devices, and send files it has |
| `modules` | use all of the user's other modules, not only those it [names](#working-together) |
| `files` | see and change what FileShare sends and receives. Whatever changes files needs this |
| `folders` | use the folders the user picks for it (`folders` in `module.configure`) |
| `disk` | use all of the user's files |
| `programs` | run programs of the user's, and reach this computer's own services |
| `administrator` | have a part that runs outside FileShare, below |

Without any, it has the files it's asked to send (to read), `/data`, a folder of
its own that's erased with it, and if it can `receive`, the folder for received
files, which the user is told as well. It
reaches no other files, no programs, and never FileShare's settings and keys,
unless it has `disk` or `programs`, which nothing holds back.

### Versions

`interface` is the oldest version of all this that has what the module can't
do without. It has two numbers:

- **The second goes up** when something is added. Modules made for `1.0` run
  in a FileShare that has `1.4`, unchanged.
- **The first goes up** when something changes or goes. A module made for `1.4`
  isn't one for `2.0` until its author made it one.

What is to go is *deprecated* first, wherever that's possible: `fsh module
interface` and the tables below say what to use instead, and building a module
in Rust warns of it. It goes on working as long as the first number stays.

A FileShare that has `2.0` may still run modules made for `1.x`, next to those
made for `2.x`. `module::OLDEST` says how far back that goes. How long is
decided each time, by what it takes to keep it up and who still needs it.

One that this FileShare can't run isn't added. If it's there already, as
FileShare was replaced by a newer or older one, it stays in the list, which
says what has to be updated, FileShare or the module. FileShare looks for a
version it can run every hour, and never replaces one that works with one that
doesn't.

What tells versions apart is the only thing that stays the same forever:
`id` and `interface` in `module.json`, and `module.hello`.

The first thing the two say to each other is `module.hello`: which version of
the interface each knows, and which functions it has. FileShare lists only
what this module may ask for. If the program lacks a function that its
version and its `capabilities` promise, FileShare doesn't use it and says
why. A module that could use something newer than its `interface` looks for it
in `Guest::hello`, and does without if it isn't there. So either side can be
updated first.

`crates/fileshare-daemon/tests/modules/echo-2.wasm` is a module from version
2.0. The tests run it for as long as FileShare runs version 2: never rebuild
it. Version 3 gets one of its own.

A module's own `version` works the same way for modules that
[use it](#working-together): a new first number says that they have to be
updated too.

### A part outside FileShare

Something WebAssembly can't do at all, such as talking to a network card,
can be a service that comes with the module:

```json
"needs": ["administrator"],
"service": {
  "says": "Runs a service that talks to your Wi-Fi card.",
  "setup": "setup.sh",
  "socket": "/run/fileshare-example.sock"
}
```

The user sees this *helper* in a box of its own: what it `says` it does and
changes, the script, whether it's set up, and buttons to set it up, do that
again or remove it. `setup.sh UID` installs it for that user or replaces an
older one, `setup.sh --remove` undoes all of that. FileShare runs it as root
when the user says so, or when they use something in the module that asks for it
(`Open::Setup`), and the system asks for the password each time. A line it
prints that starts with `NOTE:` is shown to the user. Removing the module
removes its helper first. The module reaches the socket with `Open::Service`; its name
has to be like this one, `/run/fileshare-NAME.sock`. (FileShare 0.2 took any.)
Linux with systemd only.

### Working together

A module names those it works with, where they come from, and the oldest
version that will do:

```json
"uses": [
  { "id": "photos", "from": "someone/photos", "version": "1.2" },
  { "id": "maps", "optional": true }
]
```

They're added with it, all in one question to the user, and can't be removed
while it needs them. A later version than `version` does as well, if its first
number is the same: for `1.2`, any later `1.x`. Two that need each other are refused, as
neither could ever be removed; one of them can be `optional`. A `2.0` is only installed once
no module needs `1.x`. `optional` ones are used if they're there. `from` is what
one would type for `fsh module install`; next to a package that's a file, one
named `<id>.tar.gz` is taken first. The built-in ones can be named too,
without `from`.

A module may call the methods of those it names, and open streams to them
([below](#methods-of-its-own)).

## Writing one

`crates/fileshare-module` is all a module needs, and
`crates/fileshare-module/examples/echo.rs` does a little of everything. It implements
`Guest` and hands it to `run`. Otherwise it's an ordinary tokio program with
one thread, with sockets, timers, tasks and files.

```sh
rustup target add wasm32-wasip2
cargo build --release --target wasm32-wasip2
```

This takes the settings in FileShare's `.cargo/config.toml`, which a module's
own project needs too, and LLVM's `clang` and `llvm-ar` (Apple's `clang` can't
make WebAssembly).

What WebAssembly has no way to do, the module asks FileShare for with
`open`, and gets a stream (`module::Open`): connections by a host's name,
multicast, Bluetooth, this device's addresses. `system()` says which system
it's on.

In other languages: every stream is a TCP connection to `[100::f5]:1`, which
never leaves the process. The first line on it says what's wanted, as JSON;
the answer is a line with `null` or with what went wrong. `"calls"` gives
FileShare's calls, line-delimited JSON-RPC as in `IPC.md`. All there are is
below; `module::FUNCTIONS` is the same list in the code, and a test compares
them.

### Encryption

A module can do its own, all of it inside the module, with whatever it brings
along: *ring*, a protocol of its own, `tls::own_provider()` for rustls.
FileShare sees none of the keys. FileShare's own is there to be faster:
`tls::provider()` does the handshake in the module and has FileShare encrypt
what follows, about 60 times faster on an iPhone, where WebAssembly is
interpreted. `key.make` gives the same to any other protocol. Compiled in,
both are equally fast.

### All functions

FileShare calls the module:

| Function | Params | Result | Only if it can | |
| --- | --- | --- | --- | --- |
| `module.hello` | `{interface, functions}` | `{interface, functions}` |  | What each can do for the other. The first call |
| `module.configure` | `{name, download_dir, folders}` | `true` |  | This device's name, and the folder for received files if it can `receive`. The second call, and again when they change |
| `subscribe` | – | `true` |  | From here on, tell what happens to transfers, as `event` notifications |
| `module.view` | – | `View` |  | What to show in FileShare's apps now: people, buttons, switches |
| `module.act` | `{action, on?, text?}` | `true` |  | The user used a button or switch, or typed something. Answered soon: what takes longer shows as `busy` |
| `cancel` | `{id}` | `true` |  | Stop a transfer |
| `remove` | `{id}` | `true` |  | Forget a transfer that's over |
| `send` | `{to, paths}` | `TransferSummary` | `send` | Send files to `<id>://...` |
| `accept` | `{id, dest_dir?}` | `true` | `receive` | Take what's offered |
| `reject` | `{id}` | `true` | `receive` | Turn down what's offered |
| `pause` | `{id}` | `true` | `pause` | Pause a transfer |
| `resume` | `{id}` | `true` | `pause` | Go on with a paused transfer |
| `module.dial` | `{to, door}` | `{relayed}` | `connect` | Connect to the FileShare device at `module://<id>/<to>`, and bring the connection to `door` |
| `discovery.publish` | `{record}` | `true` | `discover` | Let others find this device: its signed ID and addresses. Again every so often, and when they change |
| `discovery.lookup` | `{peer}` | `[record]` | `discover` | Find a device by its ID |
| `discovery.nearby` | – | `[record]` | `discover` | The devices nearby |
| `discovery.handle` | `{handle}` | `[record]` | `discover` | Find someone's devices by a name, an account's say |
| `discovery.nameplate.claim` | `{record}` | `nameplate` | `discover` | Choose the public half of a pairing code, and let others find this device by it |
| `discovery.nameplate.publish` | `{nameplate, record}` | `true` | `discover` | Let others find this device by one |
| `discovery.nameplate.lookup` | `{nameplate}` | `[record]` | `discover` | Find a device by one |
| `discovery.nameplate.release` | `{nameplate}` | `true` | `discover` | It was used, or isn't anymore |
| `files.prepare` | `{about, files, out}` | `[{name, path}]` | `prepare` | Change files before they're sent: which to send instead of `files`, each a `{name, path}`. New ones go into the folder `out` |
| `files.finish` | `{about, files, out}` | `[path]` | `finish` | Files arrived, and are the module's to change. For each, the one there should be now: the same, or one in the folder `out` that takes its place. What else is in `out` is put next to them |
| `chunks.open` | `door` | `{says, order}` | `pack` or `keep` | Take the calls for chunks at `door`. What the same module on other devices is told, and when its turn is: FileShare's compression is 0, what encrypts comes later |
| `chunks.begin` | `About` | true or false | `pack` | Whether to change the chunks of a transfer. `about.theirs` is what the module says on the other device, or `null` if it isn't there. An error ends the transfer |
| `module.call` | `{method, params, from?}` | `anything` | `methods` | One of its own methods, for a program or the module `from` |
| `module.stream` | `{method, params, from, door}` | `true` | `methods` | The same, but with a stream: the other end is at `door` |

With a chunk, on the stream from `chunks.open`:

| Function | With | Answer | Only if it can | |
| --- | --- | --- | --- | --- |
| `chunk.pack` | Piece; the chunk | the new one, or none | `pack` | Change a chunk that's being sent |
| `chunk.unpack` | Piece; the changed chunk | the chunk | `pack` | Undo it. FileShare checks the result |
| `chunk.find` | hashes of chunks | a byte for each, 1 or 0 | `keep` | Which of these it has |
| `chunk.read` | a chunk's hash | the chunk, or none | `keep` | Instead of having it sent |
| `chunk.stored` | `{path}`; for each chunk its place, length and hash | none | `keep` | A file arrived. Its chunks come up to 16,384 at a time, so for a large one this is called several times |

The module ends when the stream `calls` does. If it ends before, it's started again
after a second, then after up to 5 minutes. What it writes to stderr goes to
FileShare's log.

FileShare keeps the list of a module's transfers from its events
(`offer_received`, `transfer_updated`, `progress`, `transfer_removed`). Each
has `peer_fingerprint` `<id>://...`. What a module says of other transfers is
ignored, and FileShare never shows one of a module's as if it came from a device
the user has checked. Make up a new `id` for each transfer, received ones
included: with one the sender chose, two offers could share it, and FileShare
would show only one of them.

A module opens these streams:

| Stream | Params | What it is | Only if allowed | |
| --- | --- | --- | --- | --- |
| `calls` | – | `stream` |  | The stream for the calls above. The module ends when it does |
| `door` | `door` | `stream` |  | One end of a connection between two FileShare devices |
| `connect` | `{host, port, segment?}` | `stream` | `internet` or `local-network` | TCP to a host by its name or address. With `local-network` alone: names that end in `.local` |
| `addresses` | – | `[address]` | `local-network` | The addresses others may find this device at |
| `multicast` | `{group, port, interface}` | stream of datagrams | `local-network` | UDP to and from a multicast group |
| `advertise` | `{company, data, interval_ms}` | `stream` | `bluetooth` | A Bluetooth LE advertisement, for as long as the stream is open |
| `module` | `{id, method, params}` | `stream` | `modules` | A stream to the module `id`, one it names or any if it's allowed |
| `run` | `{program, args}` | stream of output | `programs` | Run a program of the user's, in the module's own folder |
| `fileshare` | – | `stream` |  | The stream for calls to FileShare |
| `setup` | – | stream of text | `administrator` | Run the package's setup script as administrator, once the user gave their password |
| `service` | – | `stream` | `administrator` | The socket of the service that script set up |

On the one called `fileshare` it calls FileShare:

| Function | Params | Result | Only if allowed | |
| --- | --- | --- | --- | --- |
| `status` | – | `Status` | `fileshare` | This device: its name, ID, version |
| `subscribe` | – | `true` | `fileshare` | From here on, hear of FileShare's transfers and devices, as `event` notifications |
| `peers.list` | – | `[PeerEntry]` | `fileshare` | The devices FileShare knows |
| `peers.add` | `{peer, addresses, name?}` | `true` | `fileshare` | Add a device the module found |
| `send` | `{to, paths}` | `TransferSummary` | `fileshare` | Send files with FileShare |
| `transfers.list` | – | `[TransferSummary]` | `fileshare` | FileShare's transfers. Of many files, `files` has the first 100, here and in events, and `counts` says how many there are |
| `transfers.get` | `{id}` | `TransferSummary` | `fileshare` | One of them |
| `transfers.files` | `{id, from?, most?}` | `[FileSummary]` | `fileshare` | Its files, from this one on |
| `cancel` | `{id, delete?}` | `true` | `fileshare` | Stop one, and `delete` what's complete of it already |
| `remove` | `{id}` | `true` | `fileshare` | Forget one that's over |
| `retry` | `{id}` | `{id}` | `fileshare` | Send one again: the new transfer |
| `module.sign` | `{id, data}` | `signature` | `fileshare` | Sign `"fileshare module\0" id "\0" data` with this device's key |
| `module.link` | `{id, from, relayed}` | `door` | (if it can `connect`) | Where to hand over a connection from another FileShare device |
| `module.reachable` | `{id, at}` | `true` | (if it can `connect`) | This device can be reached at `module://<id>/<at>`, for each of the list `at`: tell others. Replaces what was said before |
| `module.call` | `{id, method, params}` | `anything` | `modules` | Call a method of the module `id`, one it names or any if it's allowed. If that's starting, it waits |

And these are functions in its program (`wit/module.wit`):

| Function | Params | Result |  | |
| --- | --- | --- | --- | --- |
| `key.make` | cipher, key | `key` |  | A key for AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 |
| `key.seal` | nonce, aad, data | `data` |  | Encrypt |
| `key.open` | nonce, aad, data | `data` |  | Decrypt, if nothing was changed |

A `View` is all the app needs to show it; there is nothing to write for each
app:

```jsonc
{
  "problem": null,            // why it can't be used now
  "note": null,
  "people": [{
    "to": "example://desk",   // whom `send` is for
    "name": "Desk", "detail": "Computer", "online": true,
    "contact": false,         // true: the user knows them, not just the module
    "peers": [],              // their devices that run FileShare
    "actions": []             // what can be done about them
  }],
  "actions": [{
    "id": "look", "title": "Look for devices", "detail": "", "busy": false,
    "settings": false,        // true: shown in the settings
    "on": null,               // true or false: a switch
    "input": null             // {"hint", "kind": "text"|"email"|"code"}
  }]
}
```

A `contact` is listed with FileShare's own, as one person with the devices in
`peers`; the user may see it differently ([IPC.md](IPC.md#people)). `to` has to begin
with `<id>://`. What a contact or one of these devices sends is taken without asking
if the user wants that, and lets the module `receive`. It's from the contact if its address
(`peer_fingerprint`) is their `to`, or begins with that and a `/`. So say `contact`
only of whom the user has chosen, and only what's sure of whose a transfer or a
device is.

### Connecting FileShare devices

A module that can `connect` is one more way for two FileShares to reach each
other, as TCP is. An address of its kind is `module://<id>/<to>`, where `<to>`
means something to the module only.

- `module.reachable` says where this device can be reached through it.
  FileShare tells others, as it does with its own addresses, until the module
  stops.
- FileShare dials such an address with `module.dial`, when nothing better
  connects. With `"direct": true` in `module.json`, which says that
  the module's connections go straight to the other device and not through
  someone's server, it does so along with its own. `{"door": door}` opens the module's end of the connection.
- The other side hands its end over with `module.link`.
- One that finds out that someone it knows runs FileShare adds them with
  `peers.add` and that address.

FileShare runs its own encrypted session over it, as over any transport: the
module sees neither files nor keys.

### Finding FileShare devices

One that can `discover` is asked as every built-in way to find devices is: by
ID, for what's nearby, by an account's name, and by the public half of a
pairing code, its *nameplate*. In Rust it's the same trait the built-in ones
implement, `core::discovery::Discovery`, returned by `Guest::discovery`. What
it passes on are signed records that FileShare checks, so it can neither make
one up nor change one.

### Changing files

A module can take part in what FileShare sends and receives at three points.
In Rust that's one trait, `core::engine::change::Changer`, returned by
`Guest::changer`; FileShare's own compression is one too.

- **Before sending** (`prepare`): it gets the files and an empty folder, and
  says which files to send instead: the same, or new ones it wrote into that
  folder. The user's own files stay as they are. FileShare deletes the new
  ones after the transfer.
- **On the way** (`pack`): it gets each chunk before it's sent, and the same
  module on the other device undoes it. FileShare checks what comes out
  against what the sender said of it, so a mistake makes the transfer wait rather
  than damaging a file. Modules take turns by their `order`: FileShare's
  compression is 0, and what encrypts comes after it.
- **After receiving** (`finish`): it may change the files that arrived, or
  put others in their place.

And with `keep` it can hold on to chunks of files, and be asked for them
instead of the other device.

A module that isn't there when files arrive, or isn't done with them when
FileShare ends, gets them the next time both are there. So it can get the same
ones twice, as they are by then.

*Before sending* and *after receiving* also work for what other modules send
and receive. The other two are between FileShare devices.

Before the first chunk the module is asked whether it changes this transfer's
(`chunks.begin`), and told what the same module says on the other device, or
that it isn't there. **What happens then is the module's decision**: leave
the files alone, or end the transfer with a reason. It's asked again for the
same transfer if one of the devices or the module was started again, so its
answer may only depend on what it's told, and its settings. Whether it's used
at all is the user's: for everything, or only when picked for a transfer.

The calls for chunks don't fit JSON. The module opens the `door` it's given
with `chunks.open`, and FileShare writes there: four bytes (big-endian) with
the length of a JSON value, that value, four bytes with the length of the
data, and the data. The value is `{"chunk.pack": {id, file, index, name}}`,
say, or `"chunk.find"`. The answer has the same form, with `"data"`, `"none"`
or `{"error": why}`.

### Running programs

With `programs`, the stream `run` starts one of the user's programs in the
module's own folder. What the module writes is the program's input. What
comes back is a byte (1 output, 2 errors, 3 the end), four bytes (big-endian)
with a length, and as much data; at the end that's the exit code, or nothing
if it was killed. In Rust, `run_program` does it all.

### Methods of its own

With `methods`, a module has functions this interface knows nothing of, with
any JSON as params and result. Programs call them over IPC (`module.call`,
`IPC.md`), people with `fsh module call`, and modules that name this one, or
that the user allowed `modules`. It's told which module calls (`from`). For
more than a question and an answer, a module opens a stream to the other
(`Open::Module`, `Guest::stream`). So a module can be there for others: to
show them something, or to do a part of their work.

### Compiling one in

Any module can be part of the program instead of being added. FileShare then
runs the same code natively on a thread of its own, with the same calls,
capabilities and permissions. Only the operating system doesn't hold it to
the files it's given, so compile in what you trust. For this its crate needs
a library with what `main` does, and `fileshare_module::data()` for the folder
of its own:

```rust
// The module: src/lib.rs, called by src/main.rs.
pub async fn example() -> fileshare_module::ipc::Result<()> {
    fileshare_module::run(Arc::new(Example::new()), work).await
}

// The program FileShare is part of.
let example = fileshare_daemon::module::Compiled {
    about: include_str!("../../example/module.json"),
    main: || Box::pin(example::example()),
};
fileshare_daemon::start_embedded_with(options, vec![Arc::new(example)]).await?;
```

It's listed as built in: it can't be removed, or replaced by a package with
its `id`. `run_daemon_with`, and `fileshare_desktop_lib::run_with` for the
apps, take the same list.

## Apple's App Store

Its rules don't let an app download code that adds to what it does. A
version for the App Store is built with the daemon's `app-store` feature:
it has nothing to add modules with (`module.can_add` is `false`), and runs
the packages in the `modules` folder inside the app, each unpacked in a
folder with its `id`. They're reviewed with the app and updated with it. The
module's file is the same either way.

## Writing a built-in one

All but `tcp` are also cargo features. A built-in module implements
`fileshare_daemon::module::Module`: what it is, whether it's on, and a method
that is handed the daemon being put together:

```rust
#[async_trait]
impl Module for Tcp {
    fn about(&self) -> Manifest {
        let can = [Capability::Connect];
        Manifest::built_in("tcp", Kind::Transport, "TCP", "Direct connections.", &can)
    }
    fn on(&self, cfg: &DaemonConfig) -> bool {
        cfg.transports.tcp
    }
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        // setup.transport(...)
        Ok(())
    }
}
```

`setup.guest(...)` adds a `Guest`. It has all of the daemon at hand, unlike
one [compiled in](#compiling-one-in), and is passed to a program in the same
way.
