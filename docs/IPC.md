# Daemon IPC (v1)

UIs (GUI, TUI, CLI) talk to `fileshared` over a local socket:

* Unix: `$XDG_RUNTIME_DIR/fileshare/daemon.sock`, falling back to
  `<state dir>/daemon.sock`, mode 0600.
* Windows: a named pipe with a random name.

Where it is stands in `<state dir>/daemon.addr` while it runs.

The framing is newline-delimited JSON (JSON-RPC 2.0 shape). Requests carry an
`id`. Notifications from the daemon have no `id` and use the method
`"event"` with an `engine::Event` (serde, `"type"`-tagged) as the params.

| method | params | result |
| --- | --- | --- |
| `status` | – | `{peer_id, fingerprint, name, listen: [addr], discovery: [name], version, folder, metered, pause_on_metered, limits, connected: [peer], versions: {peer: "older" \| "newer"}}`; `folder` is where its key, contacts and transfers are; `versions` are those of devices with a FileShare that speaks another protocol |
| `subscribe` | – | `true`; events stream on this connection from now on |
| `transfers.list` | – | `[TransferSummary]`. Here and in events, `files` are only the first 100 if there are more. `counts` (`{files, done, without}`) says how many are wanted, are there by now, and don't come |
| `transfers.get` | `{id}` | `TransferSummary` |
| `transfers.files` | `{id, from?, most?}` | `[FileSummary]`: up to `most` (1000) of its files, from this number on |
| `transfers.browse` | `{id, folder?, from?, most?}` | `[{name, from, files, priority, size, bytes_done, missing?, file?}]`: what's in one of its folders, or outermost. `from` and `files` say which files that is |
| `transfers.brought` | `{path}` | `TransferSummary` of the transfer that the file at this place came with, or `null` |
| `transfers.picked` | – | `[path]`: all that was picked for what isn't complete yet. It may be read again |
| `transfers.map` | `{id}` | `TransferMap` (the transfer as one bar of cells) |
| `transfers.set_limit` | `{id, limit?}` | `true`; bytes/s for this transfer, absent or 0 lifts it |
| `transfers.set_priority` | `{id, files: [[from, to]], priority}` | `true`; `"high"`, `"normal"`, `"low"` or `"skip"`. `files` are ranges of numbers, without the last one |
| `transfers.allow_metered` | `{id, allow}` | `true`; lets one transfer use a metered network |
| `activity.get` | `{seconds?}` | `ActivitySnapshot` (network and disk rates) |
| `send` | `{to: peer id, handle, name, code or link, paths: [abs path], message?, modules?: [id], share?}` | `{id}`; `modules` are those that may change what's sent, instead of the ones that always do. `share` (`{id, with}`) is for those who are sent the same: [`groups.send`](#groups) sets it |
| `accept` | `{id, files?: [[from, to]], dest_dir?}` | `true`; only these files, or all |
| `reject` | `{id}` | `true` |
| `pause` / `resume` | `{id}` | `true` |
| `retry` | `{id}` | `{id}` of a new transfer: what one that's over has sent is sent once more. Of one that isn't, the files that were changed since are sent as they are now |
| `finish_without` | `{id}` | `true`; goes on without the files that can't be had |
| `cancel` | `{id, delete?}` | `true`; `delete`: files that are complete already, too |
| `remove` | `{id}` | `true` |
| `peers.list` | – | `[PeerEntry]` (includes blocked devices, `blocked: true`). `added: false` are those the user has done nothing about: they only connected, or offered something that wasn't taken. A `name` ends with the start of the ID in brackets if someone the user is surer of is called the same |
| `peers.update` | `{peer, name?, verified?, auto_accept?, asks?, dest_dir?, limits?}` | `true`. `auto_accept: true` needs a verified device (`InvalidParams` otherwise), `asks` is never to accept without asking; `verified: false` turns the one off and the other on. Both are what was said about this device alone: [`people.list`](#people) tells whose files are taken in the end, and `people.accept` changes that |
| `peers.add` | `{peer, addresses: [addr], name?}` | `true` |
| `peers.remove` | `{peer}` | `true`; forgets the device, its name, trust and settings (it can reach us again as a new device) |
| `peers.block` | `{peer, blocked?}` (default `true`) | `true`; a blocked device can't connect or send offers; blocking drops its trust and auto-accept and closes its sessions |
| `peers.nearby` | – | `[PeerRecord]` |
| `peers.discoverable` | `{secs}` | `true`; strangers nearby see this device for so long (at most 600 s) |
| `code.create` | `{ttl_secs?}` | `{code, qr_uri}`; one device can pair with it |
| `code.pair` | `{code}` | `{peer}`; also takes a link, as `qr.import` |
| `code.revoke` | `{code}` | `true`; withdraws an unused code |
| `qr.mine` | – | `{uri}`: `fileshare://peer/<peer id>?a=<addr>&a=...&n=<name>` |
| `qr.import` | `{uri}` | `{peer}`, verified: people send their link in a way they trust, or show it. The other device doesn't know who opened it, unless there's a code in it |
| `config.get` / `config.set` | `{key?, value?}` | config object. `bluetooth.receive`, `discovery.bluetooth` and the `node` limits apply at once; most others at the next start |
| `shutdown` | – | `true` |

Events (`params` of `"event"` notifications) are `offer_received`,
`transfer_updated`, `transfer_removed` (`{id}`), `progress`, `file_completed`, `session_up`,
`session_down`, `peer_updated`, `groups_changed` (ask for `groups.list` again), `warning`, `code_used` (`{nameplate, peer}`:
someone paired with our code, which is now withdrawn) and `code_burned`
(`{nameplate}`: three wrong tries disabled it). `missed`
means that there was more to say than this client has read: it asks for the lists
again.

An answer and an event can overtake each other. `TransferSummary.as_of` says when
it was so, and `transfer_removed` too: what's greater is later.

`TransferSummary.status` is `{"state": …}`: `offered`, `awaiting_decision`,
`active`, and once it's over `completed`, `rejected` or `cancelled`. While it isn't,
`waits` says why it doesn't go on, if it doesn't: `[{mine, reason, text}]`, with
`mine` for this device and not the other one, and a `text` for people to read.
`reason` is `paused` by its user, or something that ends by itself once it's put
right: `metered`, `place` (the folder can't be used), `full`, `files` (all else is
there, but some can't be had), `changed` (the same, as some were changed since: see
`retry` and `finish_without`) or `module`. No transfer ever fails.

A file that can't be had right now says why in `waits`, and one that doesn't come at
all in `failed`. `listing` is there while the sender still looks which files there
are. `unheard` means that nobody has been asked yet: the other device may be off.
`refused` says why it can't be reached, if someone on the way does: a relay that takes a
pass, for one. `version` is `older` or `newer` if theirs speaks another protocol: it waits
until that one, or this one, is updated.

`shared` is there if several were sent the same: its `id` is the same for all of
these transfers. To the receiver it says how many `others` can pass on what they
have, and how many of them are `here`.

### Reconnecting

`IpcBackend::connect_with_config` with `IpcClientConfig { reconnect: true }`
keeps reconnecting when the daemon goes away (an update or a restart),
backing off from 250 ms to 5 s, and subscribes again, so the event stream
continues. `Backend::connection_state()` reports `true`/`false` as the
connection comes and goes. Calls made while it is down wait up to the
connect timeout for it to return. The desktop app uses this, and starts
`fileshared` again if it doesn't come back within a few seconds; the CLI and
TUI keep the default (a lost connection ends them).

Errors use JSON-RPC error objects `{code, message}`.

Phones run the same daemon inside the app (`fileshare_daemon::start_embedded`)
and use its `Backend` directly, so no socket is needed there. A computer
where `fileshared` can't be started does the same, and also serves the usual
socket.

## People

Someone may be reached as several devices, and through modules. Which of these
ways lead to the same person is the user's to say; until they do, a module's
contact and the devices it says are theirs (`peers` in its view) are one. A way is
what `send` takes: a peer id, or a module's `to`.

| method | params | result |
| --- | --- | --- |
| `people.list` | – | `[{name?, plain?, accepts, ways: [{to, name?, sure}]}]`: everyone who can be sent to now, with all ways to them. `plain` is the name without the start of the ID, where it has that because another one is called the same. The first is the one to use. If they're `accepts`, files that come by a way that's `sure` are taken without asking |
| `people.join` | `{ways: [way]}` | `true`; they're one person, with everything that leads to the same as any of them, and reached the first way. With one of someone's ways it's the one to use from now on |
| `people.split` | `{way}` | `true`; it's a person of its own, whatever a module says, and isn't sure for the other one's sake |
| `people.accept` | `{way, accept}` | `true`; take their files without asking, or ask. It's for the person, with all ways to them |
| `people.block` | `{way, blocked}` | `true`; nothing comes from there any more, or it does again. Whoever's blocked isn't in `people.list`. It's for this way alone |
| `people.blocked` | – | `[{to, name?}]`: all that are blocked |

Someone `accepts` who was said so of, unless it's switched off for any way to
them. A way is `sure` that's a verified
device, a contact of a module that may `receive`, or a device that such a contact of
the same person has in `peers`. It isn't for that last reason if someone else's
contact has it there too, of whom it's switched off.

Who is known by a device that runs FileShare is still reached there when a module
names it: another way comes first once the user says so (`people.join`). A person
goes by the name the user gave to one of their devices, or else a module's. All
transfers have it as `peer_name`, and `send` takes it as `to`, with or without the
start of the ID, if it's only one's, or only one of them was verified.
`groups_changed` also tells that something here did.

## Groups

People who can be sent to at once. Those who agree to be in it pass on to each
other what the group is sent, so it takes about as long for all as for one.

| method | params | result |
| --- | --- | --- |
| `groups.list` | – | `[{to, name, owner?, asks, people: [{to, name?, shares?, left?, unheard?, new?}]}]`. `owner` is who made it, if that isn't the user. While it `asks` the user hasn't said yet whether they want to be in it. `shares`: what they said to that; `left`: they had said yes before; `unheard`: their device doesn't know of it yet; `new`: who made the group let them in since the user joined or was last told who's in it |
| `groups.create` | `{name, people: [way]}` | `{to}`; they're all asked |
| `groups.change` | `{group, name?, add?: [way], remove?: [way]}` | `true`; for who made it. Who said no is asked again if they're added |
| `groups.answer` | `{group, yes}` | `true` |
| `groups.seen` | `{group, people: [peer id]}` | `true`; the user was told that these are in it |
| `groups.leave` | `{group}` | `true`; one that the user made ends for everyone |
| `groups.send` | as `send`, with the `to` of a group | `[{to, id?, error?}]`: a transfer for each, or why there's none. An error only if nobody is sent it: also the first time after someone `new` got in without `groups.seen`. It says who |

Who doesn't agree, or is reached through a module, is sent it by this device
alone. In a group or not, everyone is asked about the files as always.

## Relays

| method | params | result |
| --- | --- | --- |
| `relay.list` / `relay.discover` / `relay.add` / `relay.remove` | see `crates/fileshare-daemon/src/modules/relay/` | relay directory management |

## Relay passes (`relay.*`)

Modules can serve extra methods under a prefix (`Setup::methods`). Clients
reach them with `Backend::call_ext`, and unknown methods fall through to it.

| method | params | result |
| --- | --- | --- |
| `relay.status` | – | `{device, passes: [pass info], servers: [{url, connected, server, access, usage? \| error?}]}` |
| `relay.pass.issue` | `{subject, days?, relay?, bytes_per_sec?, daily_bytes?, monthly_bytes?, max_channels?, label?}` | `{pass: "fsrp1.…", info}`, signed with this device's key |
| `relay.pass.add` | `{pass}` | pass info. Must be issued to this device. Saved to `[relay] passes` and presented to connected servers at once |
| `relay.pass.remove` | `{index, id?}` | the removed pass info (1-based, as listed; with its `id`, only if that's still the one there) |

`usage` is the server's `relay_usage` answer (see `RENDEZVOUS.md`).

## Modules (`module.*`)

Ways to send and receive other than FileShare's own, Bluetooth among them
(`MODULES.md`). Their transfers are in the ordinary methods and events:
`send` to `<id>://...` goes through that module, what it receives arrives as
`offer_received` (unless its sender's files are taken without asking, see
[People](#people)), and `peer_fingerprint` is
`<id>://...`. Accept, reject, cancel, retry (sender) and remove work, pause
only where the module can `pause`; speed limits and choosing files don't.

| method | params | result |
| --- | --- | --- |
| `module.list` | – | `[{id, type, name, version, description, homepage?, interface, capabilities, needs, uses, service?, built_in, on, setting, view, helper, trusted, folders, always, update, from, newer}]`: all there are, by type. `setting` is the key of a built-in one's switch, if it has one. `view` is what it shows now. `helper` is its part outside FileShare: `null`, or `{says, script, installed, busy, note}`. What follows that is what the user chose, which FileShare's own parts don't have; `from` is the link it came from, and `newer` a version there that wasn't installed by itself |
| `module.interface` | – | `{version, types, capabilities, needs, functions}`: the interface between FileShare and its modules |
| `module.act` | `{id, action, on?, text?}` | `null`; use one of its actions |
| `module.call` | `{id, method, params?}` | whatever the module's own method answers. If it's starting, this waits |
| `module.choose` | `{id, trusted?, folders?: [abs path], always?, update?}` | `null`; what the user lets it do: anything at all, use these folders, change all files and not only when picked, update by itself. The first two restart it |
| `module.helper` | `{id, on}` | `null` at once; sets its helper up or removes it. That waits for the user's password: see `helper` in `module.list` |
| `module.fetch` | `{from}` | `{token, from, installed?, asks, with}` and what its `module.json` says: gets a package, without running anything of it. `asks` is what the user has to allow it, as sentences: what it wants, unless they allowed it before for one from the same place, and that it takes the place of another. `with` has the same for each module it needs that isn't there |
| `module.can_add` | – | `false` in the App Store's version, which has no `module.fetch`, `module.install`, `module.update` or `module.remove` |
| `module.install` | `{token}` | `null`; installs what was fetched, or replaces the versions there are. An error if what the user was shown isn't true any more |
| `module.update` | `{id}` | `null`; looks for a newer version of one that came from the internet, and installs it if it wants no more. FileShare looks daily, and hourly for one it can't run, but only installs it if the module is to `update` by itself |
| `module.remove` | `{id, leave_helper?}` | `{removed}`; removes it, its data and its helper. `false` if the helper is still being removed: the module goes after it |
| `module.sign`, `module.link`, `module.reachable` | | for modules, see `MODULES.md` |
