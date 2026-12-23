# Modules and plugins

FileShare is built from parts with one job each, so that a way to connect,
to find devices or to move files can be added, turned off or left out
without touching the others.

* A **module** is compiled in. It adds transports, discovery backends, IPC
  methods or plugins to the daemon while that starts.
* A **plugin** moves files to and from something that isn't FileShare. It's
  shown, used and controlled in the same way whether it's built in or a
  program the user installed.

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

All but `tcp` are also cargo features. A module implements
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

A program with modules of its own passes them to
`fileshare_daemon::run_daemon_with`, `start_embedded_with`, or, for the phone
apps, `fileshare_desktop_lib::run_with`. That's how a plugin gets onto a
phone, where nothing can be installed.

## Using plugins

In the app: *Settings → Plugins → Add a plugin*. In a terminal:

```sh
fsh plugin install OWNER/NAME      # a GitHub project, https link, or file
fsh plugin list                    # what each reaches and can do
fsh plugin use ID ACTION [VALUE]   # on or off, or a line of text
fsh plugin remove ID
fsh send FILE --to ID://...
```

FileShare shows what a package is and asks before anything in it runs. A
plugin is a program that runs as the user and can do whatever they can.
**Its files are encrypted only as well as the other side allows**: a
transfer to something that isn't FileShare has none of FileShare's own
guarantees (`PROTOCOL.md`), which is why it has no safety words, and
why it's never accepted automatically.

## A package

A `.tar.gz` with `plugin.json` at the top:

```json
{
  "id": "example",
  "name": "Example",
  "version": "1.0.0",
  "description": "Sends files to example devices.",
  "homepage": "https://github.com/someone/example",
  "pauses": false,
  "program": "bin/example"
}
```

`id` is lowercase letters, digits and dashes; transfers go to `<id>://...`.
`pauses` says that transfers can be paused. For `owner/name`, FileShare gets
`name-OS-ARCH.tar.gz` (`linux`, `macos` or `windows`; `x86_64` or `aarch64`)
from the project's latest GitHub release.

The program is started in the package's folder with these in its
environment, and again (after 1 s, then up to 5 minutes) if it stops:

| Variable | |
| --- | --- |
| `FILESHARE_PLUGIN_DATA` | A folder it may keep things in, erased with the plugin |
| `FILESHARE_SOCKET` | The daemon's own endpoint, for a plugin that uses FileShare |

## The protocol

Line-delimited JSON-RPC on stdin and stdout, as in `IPC.md`, with the daemon
as the client. stderr goes to FileShare's log. In Rust,
`fileshare_ipc::plugin` has both ends: implement `Plugin` and call
`serve_stdio`.

| Method | Params | Result |
| --- | --- | --- |
| `plugin.configure` | `{name, download_dir}` | `true`; sent first, and when it changes |
| `subscribe` | – | `true`; from here on, `event` notifications |
| `plugin.view` | – | a `View`, below |
| `plugin.act` | `{action, on?, text?}` | `true`, soon: what takes longer shows as `busy` |
| `send` | `{to, paths}` | the `TransferSummary` |
| `accept` | `{id, dest_dir?}` | `true` |
| `reject`, `cancel`, `retry`, `remove`, `pause`, `resume` | `{id}` | `true` |
| `plugin.dial` | `{to, door}` | `{relayed}`; see below |

FileShare keeps the list of a plugin's transfers from its events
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

### Plugins that use FileShare

A plugin can help two FileShares reach each other: it finds out that someone
it knows runs FileShare too, and carries the connection. It's an ordinary
client on `FILESHARE_SOCKET`, with two more methods there:

| Method | Params | Result |
| --- | --- | --- |
| `plugin.sign` | `{id, data}` | a signature with the device's key over `"fileshare plugin\0" id "\0" data` |
| `plugin.link` | `{id, from, relayed}` | a `door` |

It adds the other device with `peers.add` and the address
`plugin://<id>/<to>`. FileShare dials that with `plugin.dial`, when nothing
better connects. A `door` is `{port, token}`: connect to that port of this
machine, write the token, and the rest is the connection. The other side
hands its end over with `plugin.link`. FileShare runs its own encrypted
session over it, as over any transport: the plugin sees neither files nor
keys.
