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
