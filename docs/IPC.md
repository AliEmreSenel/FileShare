# Daemon IPC (v1)

UIs (GUI, TUI, CLI) talk to `fileshared` over a local socket:

* Unix: `$XDG_RUNTIME_DIR/fileshare/daemon.sock`, falling back to
  `<state dir>/daemon.sock`, mode 0600.
* Windows: the named pipe `\\.\pipe\fileshare-<username>`.

The framing is newline-delimited JSON (JSON-RPC 2.0 shape). Requests carry an
`id`. Notifications from the daemon have no `id` and use the method
`"event"` with an `engine::Event` (serde, `"type"`-tagged) as the params.

| method | params | result |
| --- | --- | --- |
| `status` | – | `{peer_id, fingerprint, name, listen: [addr], discovery: [name], version, metered, pause_on_metered, limits}` |
| `subscribe` | – | `true`; events stream on this connection from now on |
| `transfers.list` | – | `[TransferSummary]` |
| `transfers.get` | `{id}` | `TransferSummary` |
| `transfers.map` | `{id}` | `TransferMap` (the transfer as one bar of cells) |
| `transfers.set_limit` | `{id, limit?}` | `true`; bytes/s for this transfer, absent or 0 lifts it |
| `transfers.set_priority` | `{id, files: [u32], priority}` | `true`; `"high"`, `"normal"`, `"low"` or `"skip"` |
| `transfers.allow_metered` | `{id, allow}` | `true`; lets one transfer use a metered network |
| `activity.get` | `{seconds?}` | `ActivitySnapshot` (network and disk rates) |
| `send` | `{to: peer id or handle or code, paths: [abs path], message?, from_identity?}` | `{id}` |
| `accept` | `{id, files?: [u32], dest_dir?}` | `true` |
| `reject` | `{id, reason?}` | `true` |
| `pause` / `resume` / `retry` | `{id}` | `true` |
| `cancel` | `{id, reason?}` | `true` |
| `remove` | `{id}` | `true` |
| `peers.list` | – | `[PeerEntry]` (includes blocked devices, `blocked: true`) |
| `peers.update` | `{peer, name?, verified?, auto_accept?, dest_dir?, preferred_identity?, limits?}` | `true`. `auto_accept: true` needs a verified device (`InvalidParams` otherwise); `verified: false` also turns auto-accept off |
| `peers.add` | `{peer, addresses: [addr], name?}` | `true` |
| `peers.remove` | `{peer}` | `true`; forgets the device, its name, trust and settings (it can reach us again as a new device) |
| `peers.block` | `{peer, blocked?}` (default `true`) | `true`; a blocked device can't connect, send offers or mailbox deliveries; blocking drops its trust and auto-accept and closes its sessions |
| `peers.nearby` | – | `[PeerRecord]` |
| `code.create` | `{ttl_secs?}` | `{code, qr_uri}`; one device can pair with it |
| `code.pair` | `{code}` | `{peer}` |
| `code.revoke` | `{code}` | `true`; withdraws an unused code |
| `qr.mine` | – | `{uri}`: `fileshare://peer/<peer id>?a=<addr>&a=...&n=<name>` |
| `qr.import` | `{uri}` | `{peer}` (pins the key as verified) |
| `config.get` / `config.set` | `{key?, value?}` | config object. `mailbox.enabled`, `bluetooth.receive`, `discovery.bluetooth` and the `node` limits apply at once; most others at the next start |
| `shutdown` | – | `true` |

Events (`params` of `"event"` notifications) are `offer_received`,
`transfer_updated`, `progress`, `file_completed`, `session_up`,
`session_down`, `peer_updated`, `warning`, `code_used` (`{nameplate, peer}`:
someone paired with our code, which is now withdrawn) and `code_burned`
(`{nameplate}`: three wrong tries disabled it).

`TransferSummary.remote_pause` says why the other side paused:
`"user"`, `"metered"`, `"cant_save"` or `"failed"` (it failed there and
continues if they retry it).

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

## Identities and accounts

| method | params | result |
| --- | --- | --- |
| `identities.list` | – | `{default, identities: [{slug, label, fingerprint, is_default}]}` |
| `identities.create` | `{label, slug?}` | identity info |
| `identities.rename` | `{slug, label}` | identity info |
| `identities.delete` | `{slug}` | `{deleted}`; erases the key for good |
| `identities.set_default` | `{slug}` | `{default}` (applies at the next start) |
| `relay.list` / `relay.discover` / `relay.star` / `relay.add` / `relay.remove` / `relay.groups.set` | see `crates/fileshare-daemon/src/relay.rs` | relay directory management |

## Relay passes (`relay.*`)

Extensions can serve extra methods under a prefix
(`EmbeddedBackend::with_method_handler`). Clients reach them with
`Backend::call_ext`, and unknown methods fall through to it.

| method | params | result |
| --- | --- | --- |
| `relay.status` | – | `{device, passes: [pass info], servers: [{url, connected, server, access, usage? \| error?}]}` |
| `relay.pass.issue` | `{subject, days?, relay?, bytes_per_sec?, daily_bytes?, monthly_bytes?, max_channels?, label?}` | `{pass: "fsrp1.…", info}`, signed with this device's key |
| `relay.pass.add` | `{pass}` | pass info. Must be issued to this device. Saved to `[relay] passes` and presented to connected servers at once |
| `relay.pass.remove` | `{index}` | the removed pass info (1-based, as listed) |

`usage` is the server's `relay_usage` answer (see `RENDEZVOUS.md`).

## Bluetooth (`bluetooth.*`)

Served by `fileshared` built with the `bluetooth` feature (the default).
Bluetooth transfers are bridged into the ordinary `transfer.*` methods and
events, like Blip ones: `transfer.send` to `bluetooth://AA:BB:CC:DD:EE:FF`
pushes files to that device, incoming pushes arrive as `OfferReceived`
(never auto-accepted), and their `peer_fingerprint` is `bluetooth://` and
the address. Accept, reject, cancel, retry (sender) and remove work;
pause, speed limits and choosing files don't. Config: `bluetooth.receive`
(off by default) and `discovery.bluetooth` (on); both apply within seconds.

| method | params | result |
| --- | --- | --- |
| `bluetooth.status` | – | `{adapter: {name, address, powered}?, files, system_share, receiving, receive_problem?, discovery, discovering, discovery_problem?}`. `files`: Object Push works here (Linux, Windows); `system_share`: `bluetooth.share` does (Android); `discovery`: BLE discovery does |
| `bluetooth.devices` | `{scan?}` | `[{address, name?, paired, kind?}]`: paired devices that take files, plus, with `scan`, others found in 8 s. `kind` is `"phone"`, `"computer"`, … |
| `bluetooth.share` | `{paths}` | `null`; hands the files to the system's Bluetooth sharing (Android only) |

## Blip interoperability (`blip.*`)

When `fileshared` runs with a Blip bridge extension (built out of tree), Blip transfers are bridged
into `subscribe` events, `transfers.list`, and `transfers.get` alongside native
FileShare transfers. On the JSON wire, Blip transfer objects and transfer-scoped
event notifications include `"protocol": "blip"` plus `"blip_user_id"` and
`"blip_device_id"`. Because Blip transfers have no native FileShare device key
or SAS, `peer_fingerprint` carries `blip://<user_id>/<device_id>` and `sas` is
empty. The standard `send` (`to: "blip:<email-or-handle>"`), `accept`,
`reject`, `pause`, `resume`, `cancel`, and `remove` methods also dispatch to
Blip when given a Blip target or transfer ID.

`level` values are `"off"`, `"signaling"` (account + LAN direct only, no Blip
relays), and `"full"` (relays allowed). Level `"off"` permits zero Blip
network connections.

| method | params | result |
| --- | --- | --- |
| `blip.status` | – | `{available, enabled, level, logged_in, connected, user_id?, email?, device_id?, origin?, last_error?}` |
| `blip.login.request_code` | `{email, device_name?}` | `{sent, expires_at?}` |
| `blip.login.complete` | `{code}` | `{user_id, email, device_id}` |
| `blip.logout` | – | `true` |
| `blip.contacts` | – | `[{user_id, device_id, handle, address, contact_name, device_name, online, pushable, is_contact}]` |
| `blip.search` | `{query, limit?}` | `[BlipDeviceInfo]` |
| `blip.send` | `{to, paths: [abs path]}` | `{id}` |
| `blip.accept` | `{id, dest?}` | `true` |
| `blip.reject` | `{id}` | `true` |
| `blip.pause` | `{id}` | `true` |
| `blip.resume` | `{id}` | `true` |
| `blip.cancel` | `{id}` | `true` |
| `blip.transfers` | – | `[BlipTransferSummary]` (`TransferSummary` + `protocol: "blip"`, `blip_user_id`, `blip_device_id`) |
| `blip.set_level` | `{level}` | `BlipStatus` |
