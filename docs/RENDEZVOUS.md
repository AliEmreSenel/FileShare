# Rendezvous, signalling and relay protocol (v2)

The server (and any third-party node running the hub) offers one WebSocket
endpoint, `GET /v2/ws`. Browsers and native clients speak the same protocol.

* **Text frames** carry JSON control messages, each with a `"t"` type field.
* **Binary frames** carry relay data: `u32be channel | payload`.
* Binary values inside JSON are standard base64 with padding.

The server is untrusted. It authenticates clients by device key only to
stop impersonation of mailboxes and signalling. It never sees transfer
plaintext, because everything relayed is a Noise session end to end.

## Authentication

```
S→C {"t":"challenge","nonce":"<b64 32>","server":"<server peer id>","limits":{...}}
C→S {"t":"auth","peer":"<peer id>","sig":"<b64 sig over 'fileshare v2 rendezvous auth\0' ‖ nonce ‖ server host as sent in Host header>"}
S→C {"t":"welcome","observed":"<ip:port as seen by server>"}
```

On error the server sends `{"t":"error","code":"...","message":"..."}` and
may close the connection. A peer id may have several concurrent connections
(one per device process). Signals go to all of them.

## Discovery

```
C→S {"t":"publish","record":"<b64 SignedPeerRecord postcard>"}   // must be signed by the authed peer
C→S {"t":"lookup","id":7,"peer":"<peer id>"}
S→C {"t":"records","id":7,"records":["<b64>", ...]}
C→S {"t":"claim_nameplate","id":8}                               // server allocates, bound to this connection, ttl from limits
S→C {"t":"nameplate","id":8,"nameplate":"482913"}
C→S {"t":"lookup_nameplate","id":9,"nameplate":"482913"}
S→C {"t":"records","id":9,"records":[...]}
C→S {"t":"release_nameplate","nameplate":"482913"}
```

## Signalling (hole punching, WebRTC SDP and candidates)

```
C→S {"t":"signal","to":"<peer id>","data":<any JSON, ≤ 16 KiB>}
S→C {"t":"signal","from":"<authenticated peer id>","data":...}
```

## Relay channels (fallback when no direct path works)

```
C→S {"t":"relay_open","to":"<peer id>","chan":<u32 chosen by opener, odd>}
S→C (to target) {"t":"relay_incoming","from":"<peer>","chan":<server-assigned u32, even>}
C→S (target)    {"t":"relay_accept","chan":<its chan>}   or {"t":"relay_close","chan":...}
S→C (to opener) {"t":"relay_ready","chan":<opener chan>}
binary frames: u32be chan | bytes   (both directions, server maps channel ids)
C↔S {"t":"relay_close","chan":...}
```

The server applies per-peer bandwidth and concurrency limits (`limits` in the
challenge). A relay channel is a plain byte stream, and the FileShare
preamble and Noise run inside it. Relayed links are reported to the user as
`relayed: true`.

The transport address of a peer reachable through a server is
`relay+wss://<host>[:port]/<peer id>` (or `relay+ws://` for local testing).

## Mailbox (tiny offline deliveries, opt-in)

```
C→S {"t":"mailbox_put","id":1,"to":"<peer>","blob":"<b64 ≤ limits.mailbox_max_bytes>","ttl":<secs>}
S→C {"t":"ok","id":1}
C→S {"t":"mailbox_list","id":2}
S→C {"t":"mailbox","id":2,"items":[{"mid":"..","from":"<peer>","size":123,"expires":...}]}
C→S {"t":"mailbox_get","id":3,"mid":".."}  →  {"t":"mailbox_item","id":3,"mid":"..","from":"..","blob":"<b64>"}
C→S {"t":"mailbox_delete","id":4,"mid":".."}
```

Blobs are sealed to the recipient by the client. The server can't read them,
and it enforces both size and count limits. The server operator can disable
the mailbox, and clients must opt in to it.

## Limits object

```json
{"max_signal_bytes":16384,"relay_bytes_per_sec":5242880,"relay_max_channels":8,
 "mailbox_max_bytes":1048576,"mailbox_max_items":32,"nameplate_ttl_secs":600,
 "record_ttl_secs":3600,"stun":["stun:host:3478"],"turn":[]}
```
