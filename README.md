FileShare
=========

Encrypted, resumable peer-to-peer file transfer for Linux, macOS, Windows,
iOS, Android and the browser, plus a self-hostable server that matches and
relays peers. Everything is written in Rust, apart from the GUI front end
(Svelte). The browser version is the same app, with the engine compiled to
WebAssembly.

What you get
------------

- **End-to-end encryption, always.** Each session runs Noise XX, with
  ChaCha20-Poly1305 or AES-GCM, and both sides prove their Ed25519 device
  keys. Pairing codes (`123456-word-word-word`) add
  SPAKE2, so a code can only be guessed online, and only three times before
  it burns. Servers, relays and DHTs only ever see ciphertext.
- **You see exactly what you receive.** Before you accept, the offer shows
  who it's from and whether you know them, the words to compare with them,
  the files with their sizes, and where they go. You can accept only some
  files or choose a different folder, also of millions.
- **Transfers that survive anything.** The receiver asks for piece by piece and
  checks each one's hash. Progress is written to disk. Transfers go on after
  network cuts, relay or server restarts, crashes on either side, and days
  offline. They wait, and say for what, while a drive is away, there's no room or
  a file can't be read, and are only over once you say so. A damaged piece is
  fetched again.
- **Either side stays in control.** Each side can pause and resume on its
  own, and either side can cancel. A receiver can also leave out files, and
  say which come first.
- **Groups that share their bandwidth.** Send to several people at once. Those
  who agreed to it pass on what they have to each other, so it takes little
  longer for ten people than for one. Every piece is still checked against
  what you signed.
- **Many ways to find and reach peers, each optional.**
  - Our rendezvous server (signalling, relay).
  - LAN (mDNS plus a multicast beacon).
  - BitTorrent mainline DHT, IPFS Kademlia, and Nostr.
  - Bluetooth LE, between FileShare devices nearby, even without Wi-Fi.
  - Transports: TCP, QUIC with STUN/ICE hole punching and TURN fallback,
    the WebSocket relay, and WebRTC, which browsers have too.
- **Bluetooth with anything.** Send files to any phone or computer that
  takes "Send via Bluetooth" (OBEX Object Push), and receive from them as
  ordinary offers, on Linux and Windows; Android hands files to the system's
  Bluetooth sharing.
- **Relays you control.** A server relays for everyone, for an allowlist,
  or for holders of a signed relay pass (`fsh relay pass issue <peer>`),
  with per-peer rate limits, daily/monthly quotas, global bandwidth and
  channel caps, and per-IP connection limits. A pass holder behind NAT stays
  reachable by anyone, and that traffic counts against the holder's quota.
- **Peer relays.** A device with a reachable port can relay for others
  (`[relay] serve = "auto"`), by default only for peers it issued a pass to.
  Relays can list themselves in a public directory on the mainline DHT. While
  none of its servers can be reached, a device behind NAT finds relays there that
  accept it (always with `find_relays = true`), or uses specific ones
  (`use_relays`). Whoever runs one sees who sends to whom, but not what.
- **Modules.** Other ways to send and receive can be added on computers and
  phones, from *Settings → Modules* or with `fsh module install`. They run
  inside FileShare, reach only what you allow them, and show up next to its
  own ([docs/MODULES.md](docs/MODULES.md)).
- **Extensible.** The core only knows the `Transport`, `SecureSuite`,
  `Discovery` and `StateStore` traits. Each backend is its own crate behind
  a cargo feature and a runtime toggle.

Layout
------

| Path | What it is |
| --- | --- |
| `crates/fileshare-core` | Identities, crypto suites, transfer engine, state store |
| `crates/fileshare-rendezvous` | `/v2/ws` rendezvous protocol, hub (server side) and client (discovery + relay transport) |
| `crates/fileshare-server` | The server: web app, rendezvous/relay, STUN, TURN |
| `crates/fileshare-nat` | QUIC transport, ICE-style hole punching, STUN client, TURN client/server, port mapping |
| `crates/fileshare-discovery` | LAN, mainline DHT, Kademlia and Nostr discovery |
| `crates/fileshare-bluetooth` | Bluetooth: Object Push file transfer with any device, BLE discovery of FileShare devices |
| `crates/fileshare-webrtc` | WebRTC data channels, the direct connections browsers have |
| `crates/fileshare-netsim` | Deterministic network simulator and chaos tests |
| `crates/fileshare-module` | What added modules are written with |
| `crates/fileshare-daemon` | `fileshared`, the background daemon that owns transfers |
| `crates/fileshare-ipc` | JSON-RPC over a local socket or named pipe, shared by every UI |
| `crates/fileshare-app` | What the desktop, phone and browser apps ask the engine |
| `crates/fileshare-web` | The engine as WebAssembly, for the browser |
| `crates/fileshare-cli` | `fileshare` / `fsh` command line |
| `crates/fileshare-tui` | Terminal UI |
| `apps/desktop` | The GUI: Tauri 2 (desktop, iOS, Android) and the web app |
| `docs/` | Architecture, wire protocol, rendezvous protocol, IPC, building |

Quick start
-----------

```sh
cargo build --release -p fileshare-server -p fileshare-daemon -p fileshare-cli

# Server (HTTP + /v2/ws rendezvous/relay on :8080, STUN on udp/3478)
./target/release/fileshare-server --config crates/fileshare-server/config.example.toml
# or: docker compose up --build

# Client: start the daemon, then use the CLI (or `fileshare-tui`, or the GUI)
./target/release/fileshared &
fsh status
fsh receive --code            # prints a code + QR, waits, shows the offer
fsh send --to 123456-word-word-word ./photos ./notes.txt
fsh ls; fsh pause <id>; fsh resume <id>; fsh cancel <id>
fsh groups create Family ann bob      # they're asked whether they want to join
fsh send --to Family ./photos
```

`fsh` works with the FileShare that runs: `fsh daemon start` starts it. Only
with `--one-shot` it does without, for a single command. `fsh send` and
`fsh receive` end with 0 only if everything arrived.

Client configuration (`~/.config/fileshare/daemon.toml` on Linux, the
platform config dir elsewhere, or `fileshared --config <path>`; `fsh config
get`/`set` edit it through the daemon):

```toml
[node]
groups = true         # sending to several people at once

[transports]
tcp = true            # direct connections
quic = true           # the same over UDP, faster over long distances
ice = true            # through home routers, agreed on through the rendezvous server; needs quic
relay = true          # fall back to the server's relay
webrtc = true         # direct connections with browsers

[discovery]
rendezvous = true
rendezvous_servers = ["wss://fs.myc.li/v2/ws"]   # the default
lan = true
discoverable = false  # strangers nearby see this device
mainline = true       # public networks: only who knows your ID finds you there
kad = true
nostr = true
bluetooth = true      # find, and be found by, FileShare devices nearby over Bluetooth LE

[bluetooth]
receive = false       # take files sent with "Send via Bluetooth" (asks first)

[relay]
passes = []           # relay passes issued to this device (fsh relay pass add)
use_relays = []       # peer relays to stay reachable through: "ws://host:port/v2/ws#<relay id>"
find_relays = false   # use other people's relays always, not only while no server can be reached
serve = "off"         # "auto": relay for others once reachable; "on": always
listen = "0.0.0.0:7480"
advertise = true      # list our relay in the public directory when serving
[relay.policy]        # same keys as the server's [rendezvous.relay]
access = "pass"
trusted_issuers = ["self"]
```

### Moving to a new computer

Your contacts know this device by its key. To go on as the same one elsewhere:

1. End FileShare on both computers: quit the app, and `fsh daemon stop`.
2. Copy its folder with the key, contacts and transfers: `~/.local/state/fileshare`
   on Linux, `~/Library/Application Support/fileshare` on macOS,
   `%APPDATA%\fileshare` on Windows. And `daemon.toml` with your settings.
3. Delete the folder on the old computer, or don't start FileShare there again.
   With the same key on two, what's sent to you arrives at either of them.

Files you were sending have to be at the same place there; otherwise their
transfers wait for them. Whoever has the folder can pass for you, so don't
send it to anyone. Without it, the new computer is a new device: add your
contacts again, and have them remove the old one.

Testing
-------

```sh
cargo test --workspace                 # unit, protocol, engine and chaos tests
scripts/e2e-relay.sh                   # real binaries: server + 2 daemons over the relay,
                                       # pause, server crash and receiver crash mid-transfer
scripts/e2e-relay-pass.sh              # relay passes: who may relay, and who pays
scripts/e2e-peer-relay.sh              # a device serving as a relay for a peer behind NAT
node scripts/e2e-web.mjs               # the web app in Chromium, with a daemon on the other end
```

`docs/BUILDING.md` covers mobile and desktop builds.
