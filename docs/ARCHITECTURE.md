# FileShare v2 architecture

FileShare is a cross-platform, end-to-end encrypted file transfer system. It
has one protocol core and interchangeable transports, discovery networks,
secure-channel suites and user interfaces.

```
 GUI (Tauri: Linux/macOS/Windows/iOS/Android)   TUI (ratatui)   CLI (fileshare / fsh)
                 \                                  |                /
                  '------------- IPC (docs/IPC.md) -'---------------'
                                     |
                        fileshared daemon (or embedded Node on mobile / one-shot CLI)
                                     |
                         fileshare-core::engine::Node
        .---------------------------+---------------------------------.
   SecureSuite (crypto)        Transport (links)                   Discovery
   noise-xx chachapoly         tcp, mem (core)                     mem (core)
   noise-xx aesgcm             quic + ICE/hole punching (nat)      rendezvous server
   + SPAKE2 code binding       relay over rendezvous (ws/quic)     LAN mDNS, mainline DHT,
   (future: TLS-RPK, PQ)       webrtc data channels (browsers)     IPFS Kademlia, Nostr,
                               Bluetooth LE (bluetooth)            Bluetooth LE
```

## Crates

| Crate | Role |
| --- | --- |
| `fileshare-core` | Identities, signed manifests, wire protocol, secure-suite/transport/discovery traits, durable store, resumable transfer engine. No network-specific code beyond TCP and in-memory test transports. |
| `fileshare-rendezvous` | Rendezvous/relay protocol (docs/RENDEZVOUS.md): shared message types, the server hub (library), and the client: a `Discovery` backend, a relay `Transport`, and a signalling channel used for hole punching and WebRTC. |
| `fileshare-nat` | NAT traversal: STUN codec, client and server, candidate gathering, UDP hole punching coordinated over rendezvous signalling, UPnP-IGD/NAT-PMP/PCP port mapping, TURN server, and the QUIC transport (`quic://`, `ice://`). |
| `fileshare-webrtc` | WebRTC data channels, the direct connections browsers have: made by the `webrtc` crate, or by the browser itself. |
| `fileshare-discovery` | Decentralised discovery backends behind cargo features: `lan` (mDNS + broadcast), `mainline` (BEP-44), `kad` (libp2p Kademlia, IPFS DHT), `nostr`. |
| `fileshare-bluetooth` | Bluetooth: file transfer with any device over OBEX Object Push (BlueZ on Linux, WinRT on Windows, the system's share on Android), and a BLE `Discovery` backend that finds FileShare devices (also iOS and macOS). See INTEROP-AIRDROP-BLUETOOTH.md. |
| `fileshare-netsim` | Deterministic simulated network (loss, reordering, duplication, corruption, latency, NAT behaviours, address changes, partitions) and the chaos test suite. |
| `fileshare-ipc` | Local IPC protocol between the daemon and UIs. |
| `fileshare-module` | What added modules are written with. They're WebAssembly, run by the daemon inside its process. |
| `fileshare-daemon` | `fileshared`: puts the Node together from built-in modules, runs added ones, owns config and transfers; serves IPC. See MODULES.md. |
| `fileshare-app` | What the desktop, phone and browser apps ask the engine, one function per question. |
| `fileshare-web` | The daemon and `fileshare-app` as WebAssembly, for the web app. `apps/desktop/src/web` is the system it runs on. |
| `fileshare-cli` | `fileshare` and `fsh`: CLI over IPC, plus a one-shot embedded mode. |
| `fileshare-tui` | Full-screen terminal UI over IPC. |
| `fileshare-server` | Public server: the web app, rendezvous/relay, STUN/TURN, and the mailbox. One binary, each part toggled in config. |
| `apps/desktop` | The GUI: Tauri 2 for desktop and mobile, and the web app. |
| `formal/` | What's proven, and how (see its README): Kani proofs of the code, and Tamarin and ProVerif models of the protocol. |

## Extension rules

* New transports implement `fileshare_core::transport::Transport` and own an
  address scheme. They must deliver a reliable, ordered byte stream and
  never assume confidentiality: the secure suite above them provides it.
* New discovery backends implement `fileshare_core::discovery::Discovery`.
  They only ever carry *self-signed* `PeerRecord`s and nameplates.
* New secure suites implement `fileshare_core::crypto::SecureSuite`. They
  must authenticate the remote's Ed25519 `PeerId` and support the PAKE
  parameter (or refuse it).
* Every backend is a cargo feature and a runtime toggle in daemon config,
  and joins the daemon as a built-in `fileshare_daemon::module::Module`.
* Whatever moves files to something other than FileShare implements
  `fileshare_ipc::module::Guest`, built in or added (MODULES.md). The
  user interfaces know modules, not any one of them.

## Security invariants (see docs/PROTOCOL.md)

1. Every session is end-to-end authenticated to a device key. Servers,
   relays, DHTs, and modules that connect or find devices never see
   plaintext or keys.
2. What the receiver gets is fixed by a manifest signed by the sender's
   device key. Every chunk is verified before it is written. A relay, a
   server or someone else who's sent the same (PROTOCOL.md, "The same for
   several") cannot substitute content or hashes.
3. Nothing reaches the destination folder unverified. Partial data lives in
   a hidden staging directory and is renamed into place only once complete.
4. Received paths are sanitised (no traversal, reserved names, or
   case-collisions) and files never overwrite existing ones.
5. Nothing is accepted without consent, except from whom the user said so:
   one contact, or all of them. A device must be verified for that, or belong
   to a contact of a module that the user lets take files
   ([IPC.md](IPC.md#people)).

Added modules are part of what the user trusts, as far as the user let them
(MODULES.md):

* One that's allowed `files` sees what is sent and received, and may change
  whole files before the sender signs them and after the receiver checked
  them. Between those two, a wrong chunk from it fails the check of 2.
* One that moves files to something other than FileShare sees those files.
  How they're protected on the way is up to it.
* What it signs with the device key can't pass for anything FileShare signs.
* With `disk`, `programs` or `administrator`, or trusted fully, it can do
  whatever the user can, and none of the above holds against it.

Much of this is proven (`formal/README.md`). On models of the protocol: 1 and
2, when the network and every module are hostile. On the code itself: that
modules can't do or sign more than they're allowed. Tests cover the rest.

## Phones in the background

* **Android**: while a transfer runs, a foreground service of type
  `dataSync` (`TransferService`) keeps the process alive and shows its
  progress. It stops when nothing is active, and after Android's daily
  six-hour `dataSync` limit. The app holds a Wi-Fi multicast lock so LAN
  discovery receives mDNS and broadcast replies.
* **iOS**: a running transfer gets a background grace period, then a
  `BGContinuedProcessingTask` on iOS 26. Nearby discovery uses the system's
  Bonjour (DNS-SD) API, which needs only `NSBonjourServices` and the
  local-network prompt, not Apple's restricted multicast entitlement.
* **Waking a phone for an incoming offer is not implemented.** A suspended
  app can't answer a dial, so a sender's offer waits until the receiver
  opens the app, or goes to the offline mailbox. Waking it needs a push
  channel: APNs for iOS (an Apple developer key held by the server
  operator), and FCM or UnifiedPush for Android. The design would be for
  the rendezvous server to send a content-free push ("someone is trying to
  reach you") when a peer dials an absent registration or deposits into its
  mailbox. The phone would register its push token with that server only,
  and the push would carry no sender or file details, so the server and
  push provider learn only that a wake-up happened. iOS limits silent pushes, so a visible notification is the
  reliable form there.

## Interoperability with AirDrop and Bluetooth

See [INTEROP-AIRDROP-BLUETOOTH.md](INTEROP-AIRDROP-BLUETOOTH.md) for what is
feasible on each platform and the recommended order of work.
