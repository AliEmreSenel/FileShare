# Modules

FileShare is built from modules with one job each, so that a way to connect,
to find devices or to move files can be added, turned off or left out
without touching the others.

Some are **built in**: compiled into FileShare, on by default. Others are
**added** by the user, on computers and phones. An added module is a
WebAssembly program that FileShare runs inside its own process, so one file
works on every system. It can reach only what the user allowed it.

A module that moves files to and from something that isn't FileShare is a
`fileshare_ipc::module::Guest`, whether it's built in (Bluetooth) or added.
It's shown, used and controlled the same way.

## Using modules

In the app: *Settings → Modules → Add a module*. In a terminal:

```sh
fsh module install OWNER/NAME      # a GitHub project, https link, or file
fsh module list                    # what each reaches and can do
fsh module use ID ACTION [VALUE]   # on or off, or a line of text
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
  "name": "Example",
  "version": "1.0.0",
  "description": "Sends files to example devices.",
  "homepage": "https://github.com/someone/example",
  "pauses": false,
  "needs": ["local-network"]
}
```

`id` is lowercase letters, digits and dashes; transfers go to `<id>://...`.
`pauses` says that transfers can be paused.

| In `needs` | It may |
| --- | --- |
| `internet` | connect to public addresses |
| `local-network` | connect to private ones, listen, and use multicast |
| `bluetooth` | advertise over Bluetooth LE |
| `fileshare` | see FileShare's devices and transfers, add devices, and send |
| `administrator` | have a part that runs outside FileShare, below |

Without any, it has the files it's asked to send (to read), the folder for
received files, and `/data`, a folder of its own that's erased with it. It
never reaches this computer's own services, other files, or FileShare's
settings and keys.

`interface` is the version of all this the module was made for. FileShare
runs modules made for any version up to its own (`module::INTERFACE`), so
what's described here only grows.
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
it's on. `tls::provider()` is for rustls: FileShare then does
the encryption itself, which is about 60 times faster on an iPhone.

In other languages: every stream is a TCP connection to `[100::f5]:1`, which
never leaves the process. The first line on it says what's wanted, as JSON;
the answer is a line with `null` or with what went wrong. `"calls"` gives
FileShare's calls, line-delimited JSON-RPC as in `IPC.md`:

| Method | Params | Result |
| --- | --- | --- |
| `module.configure` | `{name, download_dir}` | `true`; sent first, and when it changes |
| `subscribe` | – | `true`; from here on, `event` notifications |
| `module.view` | – | a `View`, below |
| `module.act` | `{action, on?, text?}` | `true`, soon: what takes longer shows as `busy` |
| `send` | `{to, paths}` | the `TransferSummary` |
| `accept` | `{id, dest_dir?}` | `true` |
| `reject`, `cancel`, `retry`, `remove`, `pause`, `resume` | `{id}` | `true` |
| `module.dial` | `{to, door}` | `{relayed}`; see below |

The module ends when that stream does. If it ends before, it's started again
after a second, then after up to 5 minutes. What it writes to stderr goes to
FileShare's log.

FileShare keeps the list of a module's transfers from its events
(`offer_received`, `transfer_updated`, `progress`, `transfer_removed`). Each
has `peer_fingerprint` `<id>://...`.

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

### Modules that use FileShare

A module can help two FileShares reach each other: it finds out that someone
it knows runs FileShare too, and carries the connection. `"fileshare"` opens
a client's connection to FileShare, with two more methods:

| Method | Params | Result |
| --- | --- | --- |
| `module.sign` | `{id, data}` | a signature with the device's key over `"fileshare module\0" id "\0" data` |
| `module.link` | `{id, from, relayed}` | a `door` |

It adds the other device with `peers.add` and the address
`module://<id>/<to>`. FileShare dials that with `module.dial`, when nothing
better connects. `{"door": door}` opens the module's end of the connection.
The other side hands its end over with `module.link`. FileShare runs its own
encrypted session over it, as over any transport: the module sees neither
files nor keys.

## Apple's App Store

Its rules don't let an app download code that adds to what it does. A
version for the App Store is built with the daemon's `app-store` feature:
it has nothing to add modules with (`module.can_add` is `false`), and runs
the packages in the `modules` folder inside the app, each unpacked in a
folder with its `id`. They're reviewed with the app and updated with it. The
module's file is the same either way.

## Built-in modules

`crates/fileshare-daemon/src/modules/`, one file each, listed in `mod.rs`:

| Module | Switch in the configuration |
| --- | --- |
| `tcp` | `transports.tcp` |
| `quic` | `transports.quic` |
| `ice` | `transports.ice` |
| `rendezvous` | `discovery.rendezvous`, `transports.relay` |
| `discovery` | `discovery.lan`, `.mainline`, `.kad`, `.nostr` |
| `webrtc` | `transports.webrtc` |
| `mailbox` | `mailbox.enabled` |
| `relay` | `relay.serve`, `relay.find_relays`, … |
| `bluetooth` | `discovery.bluetooth`, `bluetooth.receive` |

All but `tcp` are also cargo features. A built-in module implements
`fileshare_daemon::module::Module`, one method that is handed the daemon
being put together:

```rust
#[async_trait]
impl Module for Tcp {
    async fn register(&self, setup: &mut Setup) -> Result<()> {
        if setup.config().transports.tcp { /* setup.transport(...) */ }
        Ok(())
    }
}
```

`setup.module(...)` adds a `Guest`. A program with modules of its own passes
them to `fileshare_daemon::run_daemon_with`, `start_embedded_with`, or, for
the apps, `fileshare_desktop_lib::run_with`.
