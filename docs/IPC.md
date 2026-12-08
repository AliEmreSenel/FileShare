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
| `status` | – | `{peer_id, fingerprint, name, listen: [addr], discovery: [name], version}` |
| `subscribe` | – | `true`; events stream on this connection from now on |
| `transfers.list` | – | `[TransferSummary]` |
| `transfers.get` | `{id}` | `TransferSummary` |
| `send` | `{to: peer id or handle or code, paths: [abs path], message?}` | `{id}` |
| `accept` | `{id, files?: [u32], dest_dir?}` | `true` |
| `reject` | `{id, reason?}` | `true` |
| `pause` / `resume` / `retry` | `{id}` | `true` |
| `cancel` | `{id, reason?}` | `true` |
| `remove` | `{id}` | `true` |
| `peers.list` | – | `[PeerEntry]` |
| `peers.update` | `{peer, name?, verified?, auto_accept?, dest_dir?}` | `true` |
| `peers.add` | `{peer, addresses: [addr], name?}` | `true` |
| `peers.nearby` | – | `[PeerRecord]` |
| `code.create` | `{ttl_secs?}` | `{code, qr_uri}` |
| `code.pair` | `{code}` | `{peer}` |
| `qr.mine` | – | `{uri}`: `fileshare://peer/<peer id>?a=<addr>&a=...&n=<name>` |
| `qr.import` | `{uri}` | `{peer}` (pins the key as verified) |
| `config.get` / `config.set` | `{key?, value?}` | config object |
| `shutdown` | – | `true` |

Errors use JSON-RPC error objects `{code, message}`.

Mobile platforms embed `Node` directly through the same `Backend` trait the
GUI uses, so no daemon is needed there.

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
