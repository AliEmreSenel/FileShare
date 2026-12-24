# Modules

FileShare is built from modules with one job each, so that a way to connect,
to find devices or to move files can be added, turned off or left out
without touching the others.

Some are **built in**: compiled into FileShare. Others are
**added** by the user, on computers and phones. An added module is a
WebAssembly program that FileShare runs inside its own process, so one file
works on every system. It can reach only what the user allowed it. The same
code can be [compiled in](#compiling-one-in) instead.

Each says what it is in the same way, its `Manifest`: an id, a type, what it
can do, its version, and the version of the interface it was made for.
`fsh module` and the app's settings list them all.

| Type | |
| --- | --- |
| `transfer` | Moves files to and from something that isn't FileShare |
| `transport` | Connects FileShare devices |
| `discovery` | Finds FileShare devices |
| `service` | Works in the background, for this device or for others |

| Capability | |
| --- | --- |
| `send` | Send files |
| `receive` | Receive files |
| `pause` | Pause transfers and go on later |
| `retry` | Send again what failed |
| `connect` | Connect FileShare devices |
| `discover` | Find FileShare devices |
| `methods` | Has methods of its own |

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
| `bluetooth` | Bluetooth | transfer | send, receive, retry, connect, discover | `bluetooth.receive`, `discovery.bluetooth` | yes, but receiving |
| `tcp` | TCP | transport | connect | `transports.tcp` | yes |
| `quic` | QUIC | transport | connect | `transports.quic` | no |
| `ice` | ICE, through home routers; needs QUIC | transport | connect | `transports.ice` | no |
| `webrtc` | WebRTC, for browsers | transport | connect | `transports.webrtc` | no |
| `rendezvous` | Rendezvous servers, and relays | discovery | discover, connect | `discovery.rendezvous`, `transports.relay` | yes |
| `lan` | Local network | discovery | discover | `discovery.lan` | yes |
| `mainline` | BitTorrent DHT | discovery | discover | `discovery.mainline` | no |
| `kad` | IPFS DHT | discovery | discover | `discovery.kad` | no |
| `nostr` | Nostr | discovery | discover | `discovery.nostr` | no |
| `mailbox` | Mailbox | service | send, receive | `mailbox.enabled` | no |
| `relay` | Peer relay | service | connect | `relay.serve`, `relay.find_relays` | no |

These can be added:

| Id | Name | Type | Can | From |
| --- | --- | --- | --- | --- |
| `airdrop` | AirDrop | transfer | send, receive, retry | `AliEmreSenel/FileShare-airdrop` |

## Using modules

In the app: *Settings → Modules → Add a module*. In a terminal:

```sh
fsh module install OWNER/NAME      # a GitHub project, https link, or file
fsh module list                    # what each reaches and can do
fsh module show ID                 # its type, version, permissions, functions
fsh module interface               # every function, type and permission
fsh module use ID ACTION [VALUE]   # on or off, or a line of text
fsh module call ID METHOD [JSON]   # one of its own methods
fsh module remove ID
fsh send FILE --to ID://...
```

FileShare shows what a module wants to do and asks before anything in it
runs. A newer version is asked about only if it wants more.

**A module's transfers are encrypted only as well as the other side
allows.** Something that isn't FileShare has none of FileShare's own
guarantees (`PROTOCOL.md`). That's why such transfers have no safety words
and are never accepted automatically.

## A package

`NAME.tar.gz`, in the latest release of the GitHub project `OWNER/NAME`,
with the program `module.wasm` and `module.json` at the top:

```json
{
  "interface": 1,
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
| `internet` | connect to public addresses |
| `local-network` | connect to private ones, listen, and use multicast |
| `bluetooth` | advertise over Bluetooth LE |
| `fileshare` | see FileShare's devices and transfers, add devices, and send |
| `modules` | call the methods of the user's other modules |
| `administrator` | have a part that runs outside FileShare, below |

Without any, it has the files it's asked to send (to read), the folder for
received files, and `/data`, a folder of its own that's erased with it. It
never reaches this computer's own services, other files, or FileShare's
settings and keys.

### Versions

`interface` is the version of all this the module was made for. FileShare
runs modules made for any version up to its own (`module::INTERFACE`), so
what's described here only grows. One made for a later version can't be
added: it needs a newer FileShare.

The first thing the two say to each other is `module.hello`: which version of
the interface each knows, and which functions it has. FileShare lists only
what this module may ask for. If the program lacks a function that its
version and its `capabilities` promise, FileShare doesn't use it and says
why. A module that wants something newer than the FileShare it's in looks for
it in `Guest::hello`, and does without. So either side can be updated first.

`crates/fileshare-daemon/tests/modules/echo-1.wasm` is a module from version
1 that the tests go on running. Never rebuild it; add one for version 2.

### A part outside FileShare

Something WebAssembly can't do at all, such as talking to a network card,
can be a service that comes with the module:

```json
"needs": ["administrator"],
"service": { "setup": "setup.sh", "socket": "/run/example.sock" }
```

`setup.sh` installs it. FileShare runs that as root when the module asks
(`Open::Setup`), after the system has asked the user for their password. The
module reaches the socket with `Open::Service`. Linux with systemd only.

## Writing one

`crates/fileshare-module` is all a module needs, and
`crates/fileshare-module/examples/echo.rs` is a complete one. It implements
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
| `module.configure` | `{name, download_dir}` | `true` |  | This device's name and folder. The second call, and again when they change |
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
| `retry` | `{id}` | `true` | `retry` | Send again what failed |
| `module.dial` | `{to, door}` | `{relayed}` | `connect` | Connect to the FileShare device at `module://<id>/<to>`, and bring the connection to `door` |
| `discovery.publish` | `{record}` | `true` | `discover` | Let others find this device: its signed ID and addresses. Again every so often, and when they change |
| `discovery.lookup` | `{peer}` | `[record]` | `discover` | Find a device by its ID |
| `discovery.nearby` | – | `[record]` | `discover` | The devices nearby |
| `discovery.handle` | `{handle}` | `[record]` | `discover` | Find someone's devices by a name, an account's say |
| `discovery.nameplate.claim` | `{record}` | `nameplate` | `discover` | Choose the public half of a pairing code, and let others find this device by it |
| `discovery.nameplate.publish` | `{nameplate, record}` | `true` | `discover` | Let others find this device by one |
| `discovery.nameplate.lookup` | `{nameplate}` | `[record]` | `discover` | Find a device by one |
| `discovery.nameplate.release` | `{nameplate}` | `true` | `discover` | It was used, or isn't anymore |
| `module.call` | `{method, params}` | `anything` | `methods` | One of its own methods, for a program or module that knows it |

The module ends when that stream does. If it ends before, it's started again
after a second, then after up to 5 minutes. What it writes to stderr goes to
FileShare's log.

FileShare keeps the list of a module's transfers from its events
(`offer_received`, `transfer_updated`, `progress`, `transfer_removed`). Each
has `peer_fingerprint` `<id>://...`.

A module opens these streams:

| Stream | Params | What it is | Only if allowed | |
| --- | --- | --- | --- | --- |
| `calls` | – | `stream` |  | The stream for the calls above. The module ends when it does |
| `door` | `door` | `stream` |  | One end of a connection between two FileShare devices |
| `connect` | `{host, port, segment?}` | `stream` | `internet` or `local-network` | TCP to a host by its name or address |
| `addresses` | – | `[address]` | `local-network` | The addresses others may find this device at |
| `multicast` | `{group, port, interface}` | stream of datagrams | `local-network` | UDP to and from a multicast group |
| `advertise` | `{company, data, interval_ms}` | `stream` | `bluetooth` | A Bluetooth LE advertisement, for as long as the stream is open |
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
| `transfers.list` | – | `[TransferSummary]` | `fileshare` | FileShare's transfers |
| `transfers.get` | `{id}` | `TransferSummary` | `fileshare` | One of them |
| `cancel` | `{id}` | `true` | `fileshare` | Stop one |
| `remove` | `{id}` | `true` | `fileshare` | Forget one that's over |
| `retry` | `{id}` | `true` | `fileshare` | Send one again |
| `module.sign` | `{id, data}` | `signature` | `fileshare` | Sign `"fileshare module\0" id "\0" data` with this device's key |
| `module.link` | `{id, from, relayed}` | `door` | (if it can `connect`) | Where to hand over a connection from another FileShare device |
| `module.reachable` | `{id, at}` | `true` | (if it can `connect`) | This device can be reached at `module://<id>/<at>`, for each of the list `at`: tell others. Replaces what was said before |
| `module.call` | `{id, method, params}` | `anything` | `modules` | Call a method of the module `id` |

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
    "contact": false,         // true: listed with FileShare's own contacts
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

### Connecting FileShare devices

A module that can `connect` is one more way for two FileShares to reach each
other, as TCP is. An address of its kind is `module://<id>/<to>`, where `<to>`
means something to the module only.

- `module.reachable` says where this device can be reached through it.
  FileShare tells others, as it does with its own addresses, until the module
  stops.
- FileShare dials such an address with `module.dial`, when nothing better
  connects. `{"door": door}` opens the module's end of the connection.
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

### Methods of its own

With `methods`, a module has functions this interface knows nothing of, with
any JSON as params and result. Programs call them over IPC (`module.call`,
`IPC.md`), people with `fsh module call`, and other modules if the user
allowed them `modules`. So a module can be there for others: to show them
something, or to do a part of their work.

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
