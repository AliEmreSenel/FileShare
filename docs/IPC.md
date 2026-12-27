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
| `status` | – | `{peer_id, fingerprint, name, listen: [addr], discovery: [name], version, folder, metered, pause_on_metered, limits}`; `folder` is where its key, contacts and transfers are |
| `subscribe` | – | `true`; events stream on this connection from now on |
| `transfers.list` | – | `[TransferSummary]`. Here and in events, `files` are only the first 100 if there are more: then `short` (`{files, done, failed}`) says how many there are, are there by now, and couldn't be sent |
| `transfers.get` | `{id}` | `TransferSummary` with all its files |
| `transfers.map` | `{id}` | `TransferMap` (the transfer as one bar of cells) |
| `transfers.set_limit` | `{id, limit?}` | `true`; bytes/s for this transfer, absent or 0 lifts it |
| `transfers.set_priority` | `{id, files: [u32], priority}` | `true`; `"high"`, `"normal"`, `"low"` or `"skip"` |
| `transfers.allow_metered` | `{id, allow}` | `true`; lets one transfer use a metered network |
| `activity.get` | `{seconds?}` | `ActivitySnapshot` (network and disk rates) |
| `send` | `{to: peer id, handle, name, code or link, paths: [abs path], message?, from_identity?, modules?: [id], share?}` | `{id}`; `modules` are those that may change what's sent, instead of the ones that always do. `share` (`{id, with}`) is for those who are sent the same: [`groups.send`](#groups) sets it |
| `accept` | `{id, files?: [u32], dest_dir?}` | `true` |
| `reject` | `{id, reason?}` | `true` |
| `pause` / `resume` | `{id}` | `true` |
| `retry` | `{id}` | `true`; one that was declined or cancelled is sent again as a new one, with what was picked then |
| `cancel` | `{id, reason?}` | `true` |
| `remove` | `{id}` | `true` |
| `peers.list` | – | `[PeerEntry]` (includes blocked devices, `blocked: true`). `added: false` are those the user has done nothing about: they only connected, or offered something that wasn't taken. A `name` ends with the start of the ID in brackets if someone the user is surer of is called the same |
| `peers.update` | `{peer, name?, verified?, auto_accept?, asks?, dest_dir?, preferred_identity?, limits?}` | `true`. `auto_accept: true` needs a verified device (`InvalidParams` otherwise), `asks` is never to accept without asking; `verified: false` turns the one off and the other on. Both are what was said about this device alone: [`people.list`](#people) tells whose files are taken in the end, and `people.accept` changes that |
| `peers.add` | `{peer, addresses: [addr], name?}` | `true` |
| `peers.remove` | `{peer}` | `true`; forgets the device, its name, trust and settings (it can reach us again as a new device) |
| `peers.block` | `{peer, blocked?}` (default `true`) | `true`; a blocked device can't connect, send offers or mailbox deliveries; blocking drops its trust and auto-accept and closes its sessions |
| `peers.nearby` | – | `[PeerRecord]` |
| `code.create` | `{ttl_secs?}` | `{code, qr_uri}`; one device can pair with it |
| `code.pair` | `{code}` | `{peer}`; a link, also one with a code in it, is as good as with `link.open` |
| `code.revoke` | `{code}` | `true`; withdraws an unused code |
| `qr.mine` | – | `{uri}`: `fileshare://peer/<peer id>?a=<addr>&a=...&n=<name>` |
| `qr.import` | `{uri}` | `{peer}`, verified: only for what the user's own camera saw |
| `link.open` | `{uri}` | `{peer}`; as `qr.import`, for a link that was opened, typed or pasted: anyone may have put it there, so who isn't verified already isn't then either |
| `config.get` / `config.set` | `{key?, value?}` | config object. `mailbox.enabled`, `node.accept_from_contacts`, `bluetooth.receive`, `discovery.bluetooth` and the `node` limits apply at once; most others at the next start |
| `shutdown` | – | `true` |

Events (`params` of `"event"` notifications) are `offer_received`,
`transfer_updated`, `transfer_removed` (`{id}`), `progress`, `hashing`, `file_completed`, `session_up`,
`session_down`, `peer_updated`, `groups_changed` (ask for `groups.list` again), `warning`, `code_used` (`{nameplate, peer}`:
someone paired with our code, which is now withdrawn) and `code_burned`
(`{nameplate}`: three wrong tries disabled it). `hashing` (`{id, hashing}`) is
how far `preparing` or `checking_progress` of that transfer is by now. `missed`
means that there was more to say than this client has read: it asks for the lists
again.

An answer and an event can overtake each other. `TransferSummary.as_of` says when
it was so, and `transfer_removed` too: what's greater is later.

`TransferSummary.remote_pause` says why the other side paused:
`"user"`, `"metered"`, `"cant_save"` (or, if it's the sender, it can't read
the files for the moment) or `"failed"` (it failed there and continues if they
retry it).

What a transfer waits for on this side is in `paused_reason`, for its user to
read: a drive or files that aren't there, no space. It goes on by itself once
that's over, or with `resume` without them. That's also so while it's `preparing`.
For a file that comes after all others, since something is wrong with it, `waits`
says what. `unheard` means that nobody has been asked yet: the other device may be
off.

`shared` is there if several were sent the same: its `id` is the same for all of
these transfers. To the receiver it says how many `others` can pass on what they
have, how many of them are `here`, and how many bytes were `got` from them and
`given` to them.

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

What the user says about someone, and all settings, count for all identities.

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

Someone `accepts` who was said so of, or anyone with `node.accept_from_contacts`,
unless it's switched off for any way to them. A way is `sure` that's a verified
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
| `groups.list` | – | `[{to, name, me, owner?, asks, people: [{to, name?, shares?, left?, unheard?, new?}]}]`. `me` is which of the user's identities is in it, `owner` who made it, if that isn't the user. While it `asks` the user hasn't said yet whether they want to be in it. `shares`: what they said to that; `left`: they had said yes before; `unheard`: their device doesn't know of it yet; `new`: who made the group let them in since the user joined or was last told who's in it |
| `groups.create` | `{name, people: [way]}` | `{to}`; they're all asked |
| `groups.change` | `{group, name?, add?: [way], remove?: [way]}` | `true`; for who made it. Who said no is asked again if they're added |
| `groups.answer` | `{group, yes}` | `true` |
| `groups.seen` | `{group, people: [peer id]}` | `true`; the user was told that these are in it |
| `groups.leave` | `{group}` | `true`; one that the user made ends for everyone |
| `groups.send` | as `send`, with the `to` of a group | `[{to, id?, error?}]`: a transfer for each, or why there's none. An error only if nobody is sent it: also the first time after someone `new` got in without `groups.seen`. It says who |

Who doesn't agree, or is reached through a module, is sent it by this device
alone. In a group or not, everyone is asked about the files as always.

## Identities and accounts

| method | params | result |
| --- | --- | --- |
| `identities.list` | – | `{default, identities: [{slug, label, fingerprint, is_default, running}]}`. The transfers of one that isn't `running` (yet) aren't listed |
| `identities.create` | `{label, slug?}` | identity info |
| `identities.rename` | `{slug, label}` | identity info |
| `identities.delete` | `{slug}` | `{deleted}`; cancels its transfers, and erases the key for good |
| `identities.set_default` | `{slug}` | `{default}` (applies at the next start) |
| `relay.list` / `relay.discover` / `relay.star` / `relay.add` / `relay.remove` / `relay.groups.set` | see `crates/fileshare-daemon/src/modules/relay/` | relay directory management |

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
| `module.list` | – | `[{id, type, name, version, description, homepage?, interface, capabilities, needs, uses, service?, built_in, on, view, helper, trusted, folders, always, from, newer}]`: all there are, by type. `view` is what it shows now. `helper` is its part outside FileShare: `null`, or `{says, script, installed, busy, note}`. What follows that is what the user chose, which FileShare's own parts don't have; `from` is the link it came from, and `newer` a version there that wants more than this one |
| `module.interface` | – | `{version, types, capabilities, needs, functions}`: the interface between FileShare and its modules |
| `module.act` | `{id, action, on?, text?}` | `null`; use one of its actions |
| `module.call` | `{id, method, params?}` | whatever the module's own method answers. If it's starting, this waits |
| `module.choose` | `{id, trusted?, folders?: [abs path], always?}` | `null`; what the user lets it do: anything at all, use these folders, change all files and not only when picked. The first two restart it |
| `module.helper` | `{id, on}` | `null` at once; sets its helper up or removes it. That waits for the user's password: see `helper` in `module.list` |
| `module.fetch` | `{from}` | `{token, from, installed?, asks, with}` and what its `module.json` says: gets a package, without running anything of it. `asks` is what the user has to allow it, as sentences: what it wants, unless they allowed it before for one from the same place, and that it takes the place of another. `with` has the same for each module it needs that isn't there |
| `module.can_add` | – | `false` in the App Store's version, which has no `module.fetch`, `module.install`, `module.update` or `module.remove` |
| `module.install` | `{token}` | `null`; installs what was fetched, or replaces the versions there are. An error if what the user was shown isn't true any more |
| `module.update` | `{id}` | `null`; looks for a newer version of one that came from the internet, and installs it if it wants no more. FileShare does this daily, and hourly for one it can't run |
| `module.remove` | `{id, leave_helper?}` | `{removed}`; removes it, its data and its helper. `false` if the helper is still being removed: the module goes after it |
| `module.sign`, `module.link`, `module.reachable` | | for modules, see `MODULES.md` |
