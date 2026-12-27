# Rendezvous, signalling and relay protocol (v2)

The server (and any third-party node running the hub) offers one WebSocket
endpoint, `GET /v2/ws`. Browsers and native clients speak the same protocol.

* **Text frames** carry JSON control messages, each with a `"t"` type field.
* **Binary frames** carry relay data: `u32be channel | payload`.
* Binary values inside JSON are standard base64 with padding.

The server is untrusted. It authenticates clients by device key only to
stop impersonation of mailboxes and signalling. It never sees transfer
plaintext, because everything relayed is a Noise session end to end.

What a client asks is done in one piece, with everything others are told about
it. A client gets every answer, or its connection ends. `formal/README.md`
says what of this page is proven.

## Authentication

```
S→C {"t":"challenge","nonce":"<b64 32>","server":"<server peer id>","limits":{...},"login":2}
C→S {"t":"auth","peer":"<peer id>","sig":"<b64 sig>",
     "passes":["fsrp1.…"]}                       // optional, see "Relay access"
S→C {"t":"welcome","observed":"<ip:port as seen by server>",
     "turn":[{"urls":["turn:host:3479"],"username":"<expiry>:<peer id>","password":"<b64>","expires":<unix>,"lasts":<seconds>}]}
```

The signature says which server is meant. Clients use servers of strangers too
(see "Public directory"), and those could pass on a login to another server and
be there in the client's place. It's over

* `'fileshare v2 rendezvous login\0' ‖ nonce ‖ the server's 32-byte key`, if the
  client knows that key from an address or the TLS certificate. Servers take it
  only with their own key.
* `'fileshare v2 rendezvous auth\0' ‖ nonce ‖ host as sent in the Host header`,
  if it only knows the name, or the challenge has no `"login":2` (older
  servers). Servers take it only with a name they know to be theirs
  (`public_host`; `localhost` is anyone's). A server that has none configured
  takes any name and can't tell. Peer relays have no name, so clients have to
  know their key.

`turn` is present when the server runs TURN with a shared secret and the
peer may relay (see "TURN logins").

On error the server sends `{"t":"error","code":"...","message":"..."}` and
may close the connection. A server over its session caps answers a login with
`too_many_connections` and closes. Sessions count from the login, in total and
per client IP (IPv6 per /64). Before that a connection has one of a few places,
an eighth of the total but at least 64, for as long as `auth_timeout` allows. If
all are taken, the oldest from the address with the most of them is closed.

A client that knows the server's key (a peer relay, whose address names it)
must compare it with `server` in the challenge and refuse a mismatch. A peer id may have several concurrent connections
(one per device process). Signals go to all of them.

Over WebSockets both sides send a ping after 30 s in which nothing came, and
take the other for gone when two in a row are followed by nothing.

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

A client that lost its connection claims its code again
(`{"t":"claim_nameplate","id":8,"nameplate":"482913"}`), and gets it even if the
server still has the old connection. Nobody else does.

What a device says last about itself counts, for `record_ttl_secs` from then on:
its clock may be wrong. One client address (IPv6 per /64) can have at most a
quarter of the records a server has room for.

## Signalling (hole punching, WebRTC SDP and candidates)

```
C→S {"t":"signal","to":"<peer id>","data":<any JSON, ≤ 16 KiB>}
S→C {"t":"signal","from":"<authenticated peer id>","data":...}
```

## Relay channels (fallback when no direct path works)

```
C→S {"t":"relay_open","to":"<peer id>","chan":<u32 chosen by opener, odd, a new one each time>}
S→C (to target) {"t":"relay_incoming","from":"<peer>","chan":<server-assigned u32, even>}
C→S (target)    {"t":"relay_accept","chan":<its chan>}   or {"t":"relay_close","chan":...}
S→C (to opener) {"t":"relay_ready","chan":<opener chan>}
binary frames: u32be chan | bytes   (both directions, server maps channel ids)
C↔S {"t":"relay_close","chan":...}
S→C {"t":"relay_close","chan":...,"code":"<why>","message":"..."}
```

The server applies per-peer bandwidth and concurrency limits (`limits` in the
challenge), plus optional server-wide caps on relay bandwidth and channels.
Only the channels a device opens count against its own limit, at most four of
them to the same device. If a device has as many from others as it may, someone
new still gets one, in place of the oldest of the address that has most of them.
If the server itself refuses or closes a channel, it says why: `relay_limit`,
`relay_forbidden`, `relay_quota`, `peer_offline` or `relay_disabled` (older
servers send that in an error next to it). When a channel closes, the other end
first gets all that was sent on its way. A relay channel is a plain byte stream, and the FileShare
preamble and Noise run inside it. Relayed links are reported to the user as
`relayed: true`.

The transport address of a peer reachable through a server is
`relay+wss://<host>[:port]/<peer id>`, `relay+quic://<host>[:port]/<peer id>` (UDP QUIC relay, default port 4433), or `relay+ws://` for local testing.

## Mailbox (tiny offline deliveries, opt-in)

```
C→S {"t":"mailbox_put","id":1,"to":"<peer>","blob":"<b64 ≤ limits.mailbox_max_bytes>","ttl":<secs>}
S→C {"t":"ok","id":1}
C→S {"t":"mailbox_list","id":2}
S→C {"t":"mailbox","id":2,"items":[{"mid":"..","from":"<peer>","size":123,"expires":...}]}
C→S {"t":"mailbox_get","id":3,"mid":".."}  →  {"t":"mailbox_item","id":3,"mid":"..","from":"..","blob":"<b64>"}
C→S {"t":"mailbox_delete","id":4,"mid":".."}
```

A server whose `limits.mailbox_pieces` is true also takes and gives items in
pieces of 32 KiB, and clients use that. So a slow connection has time for a
large item, what's relayed over it gets its turn in between, and a server
without room says so after the first piece:

```
C→S {"t":"mailbox_put","id":5,"to":"<peer>","blob":"<b64>","ttl":<secs>,"piece":{"nr":<number>,"at":<offset>,"len":<whole size>}}
S→C {"t":"ok","id":5}
C→S {"t":"mailbox_get","id":6,"mid":"..","at":<offset>}
```

`nr` is the sender's number for the item. One with the same number, sender and
recipient takes the place of the one before, so an item that's left again after
its answer got lost is there once. After a refusal a client waits a minute
before it tries that server and recipient again, and twice as long each time,
up to six hours.

Blobs are sealed to the recipient by the client. The server can't read them,
and it enforces both size and count limits. One client address (IPv6 per /64)
can fill at most half of a mailbox, and a quarter of the storage for all, and
leave at most 60 items a minute. An item counts with 8 KiB more than its size:
that's about what its file and what's known of it take up. The
server operator can disable the mailbox, and clients must opt in to it. What's
in it is on the server's disk before the server says `ok`, and still there
after a restart. A client leaves an item on each server it uses, as nobody
knows which the other one will ask first.

A client that doesn't read its answers gets no more of them: with 1 MiB
waiting, the server reads no further requests, and one that takes nothing for
30 seconds is disconnected.

## Relay access and quotas

A server (or peer relay) relays for everyone, or only for some peers:

* `open`: any authenticated peer.
* `allowlist`: peers the operator lists.
* `pass`: allowlisted peers plus holders of a **relay pass** from an issuer
  the server trusts. The challenge's `limits.pass_issuers` lists those
  issuers, and a client presents only passes from them.

A pass is signed by the issuer's Ed25519 key for one subject peer:

```
text  = "fsrp1." || base64url(postcard({body, sig}))
body  = {version: 1, issuer, subject, relay?, not_before, not_after,
         bytes_per_sec?, daily_bytes?, monthly_bytes?, max_channels?, label?}
sig   = Ed25519(issuer, "fileshare v2 relay pass\0" || postcard(body))
```

The server checks the issuer, subject (the authenticated peer), validity
window, the optional `relay` binding (its own key) and the signature. A
valid pass authorizes the peer, and its limits replace the server defaults.
Per-peer overrides set by the operator win over both. Passes need no server
state, and the issuer can stay offline.

A relay channel opens when **either** endpoint is authorized (or, if the
operator chooses, only when both are). Frames each side sends are charged to
that side if it is authorized, else to the other side. So an authorized peer
behind NAT stays reachable by anyone, and the traffic counts against its own
rate and daily/monthly quotas (UTC days, calendar months). Who pays is decided
for each frame. A channel whose payer runs out of quota is closed with
`relay_quota`, and one that nobody may use any more, as the pass ended or was
replaced, with `relay_forbidden`. The passes a peer presented last count, on
whichever of its connections. A TURN login ends when the pass does.

```
C→S {"t":"relay_usage","id":5}
S→C {"t":"relay_usage","id":5,"usage":{"authorized":true,"bytes_per_sec":5242880,"max_channels":8,
     "day_bytes":0,"day_limit":5368709120,"month_bytes":0,"pass_expires":1797000000}}
C→S {"t":"present","id":6,"passes":["fsrp1.…"]}     // replace passes mid-session; answered with relay_usage
```

## TURN logins

A server that runs its TURN relay with a shared secret gives each
authenticated peer that may relay its own short-lived login, in `welcome`
and on request:

```
C→S {"t":"turn_credentials","id":8}
S→C {"t":"turn_credentials","id":8,"turn":[{"urls":[...],"username":"...","password":"...","expires":...,"lasts":...}]}
```

This is the TURN REST scheme: `username = "<expiry>:<peer id>"` and
`password = base64(HMAC-SHA1(secret, username))`, so the TURN relay checks a
login with the secret alone and refuses it after `expiry`. Logins follow the
relay policy: under `access = "pass"` or `"allowlist"`, peers that may not
open relay channels get none. `lasts` says how many seconds a login is good for
from then on, for those with another clock. Clients renew a login after half of
that time, and ask only servers that gave one at authentication (older
servers do not know the request). Native ICE (QUIC over TURN/UDP) and WebRTC,
including browsers, use the logins as their last-resort path.

## Reachability probe

```
C→S {"t":"probe","id":7,"port":7480}
S→C {"t":"probe","id":7,"target":"wss://203.0.113.5:7480/v2/ws","server":"<key in its challenge>"}   // or "error"
```

The server dials `wss://<the caller's own IP>:<port>/v2/ws` (with `ws://` fallback for legacy unencrypted relays), never anywhere
else, validates the peer relay's self-signed Ed25519 TLS certificate against the challenge `server` key, and reports the result. A device uses this to check
it can serve as a peer relay. One probe per connection runs at a time.

## Peer relays

Any device can run the hub and relay for others (`[relay] serve` in the
daemon config). It runs over TLS (`wss://.../v2/ws`, plus optional QUIC on the same UDP port) using a self-signed X.509 certificate bound to the device's Ed25519 key, so its relay passes are
the ones that device issues. The default policy is `access = "pass"` with
`trusted_issuers = ["self"]`: the device relays only for peers it gave a
pass to, capped at 4 MiB/s in total.

Addresses through a peer relay name the relay's key before the peer:

```
relay+wss://203.0.113.5:7480/<relay id>/<peer id>
```

A client dialling such an address pins both the TLS certificate's Ed25519 SPKI and the challenge key, refusing a relay that answers with another
key. Clients keep one connection per relay host (`RelayPool`), opening
connections on demand for relays they only see in other peers' addresses.

**Public directory.** Relays that want to be found announce their port
(BEP 5 `announce_peer`) on the mainline DHT under the infohash
`SHA-1("fileshare v2 relay directory")` =
`d65d07a9585309396b275fc57a2a2f74b13203cf`. A device looking for relays
lists that infohash (`get_peers`), reads each candidate's challenge (key,
`relay_access`, `pass_issuers`, rates), connects to those that would accept
it, keeps the ones whose `relay_usage` says `authorized`, and advertises its
address through them. With `serve = "auto"` a relay only announces itself
after the probe above succeeds (trying a PCP/NAT-PMP/UPnP TCP mapping
first).

## Limits object

```json
{"max_signal_bytes":16384,"relay_bytes_per_sec":5242880,"relay_max_channels":8,
 "mailbox_max_bytes":1048576,"mailbox_max_items":32,"nameplate_ttl_secs":600,
 "record_ttl_secs":3600,"stun":["stun:host:3478"],"turn":[],
 "relay_access":"open","pass_issuers":[]}
```

`relay_access` and `pass_issuers` are absent on older servers, which are
open.
