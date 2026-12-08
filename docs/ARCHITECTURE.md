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
   noise-xx aesgcm (WebCrypto) quic + ICE/hole punching (nat)      rendezvous server
   + SPAKE2 code binding       relay over rendezvous (ws/quic)     LAN mDNS, mainline DHT,
   (future: TLS-RPK, PQ)       webrtc data channels (browsers)     IPFS Kademlia, Nostr,
                               blip relays (blip)                  Blip accounts (blip)
```

## Crates

| Crate | Role |
| --- | --- |
| `fileshare-core` | Identities, signed manifests, wire protocol, secure-suite/transport/discovery traits, durable store, resumable transfer engine. No network-specific code beyond TCP and in-memory test transports. |
| `fileshare-rendezvous` | Rendezvous/relay protocol (docs/RENDEZVOUS.md): shared message types, the server hub (library), and the client: a `Discovery` backend, a relay `Transport`, and a signalling channel used for hole punching and WebRTC. |
| `fileshare-nat` | NAT traversal: STUN codec, client and server, candidate gathering, UDP hole punching coordinated over rendezvous signalling, UPnP-IGD/NAT-PMP/PCP port mapping, TURN server, and the QUIC transport (`quic://`, `ice://`). |
| `fileshare-webrtc` | WebRTC data-channel transport (str0m) so native nodes and browsers interoperate. |
| `fileshare-discovery` | Decentralised discovery backends behind cargo features: `lan` (mDNS + broadcast), `mainline` (BEP-44), `kad` (libp2p Kademlia, IPFS DHT), `nostr`. |
| `fileshare-blip` | Unofficial Blip interoperability: accounts, discovery, signalling and relays, bit-exact with Blip's protocols. Off by default, with per-user levels: `off`, `signaling`, `full`. |
| `fileshare-netsim` | Deterministic simulated network (loss, reordering, duplication, corruption, latency, NAT behaviours, address changes, partitions) and the chaos test suite. |
| `fileshare-ipc` | Local IPC protocol between the daemon and UIs. |
| `fileshare-daemon` | `fileshared`: owns the Node, config, discovery, and transfers; serves IPC. |
| `fileshare-cli` | `fileshare` and `fsh`: CLI over IPC, plus a one-shot embedded mode. |
| `fileshare-tui` | Full-screen terminal UI over IPC. |
| `fileshare-server` | Public server: the legacy web upload/download routes (unchanged), the v2 browser P2P page, rendezvous/relay, STUN/TURN, and the mailbox. One binary, each part toggled in config. |
| `apps/desktop` | Tauri 2 GUI for desktop and mobile. |
| `formal/` | ProVerif/Tamarin models of the handshake and transfer protocol. Kani harnesses live next to the code. |

## Extension rules

* New transports implement `fileshare_core::transport::Transport` and own an
  address scheme. They must deliver a reliable, ordered byte stream and
  never assume confidentiality: the secure suite above them provides it.
* New discovery backends implement `fileshare_core::discovery::Discovery`.
  They only ever carry *self-signed* `PeerRecord`s and nameplates.
* New secure suites implement `fileshare_core::crypto::SecureSuite`. They
  must authenticate the remote's Ed25519 `PeerId` and support the PAKE
  parameter (or refuse it).
* Every backend is a cargo feature and a runtime toggle in daemon config.

## Security invariants (see docs/PROTOCOL.md)

1. Every session is end-to-end authenticated to a device key. Servers,
   relays, DHTs and Blip never see plaintext or keys.
2. What the receiver gets is fixed by a manifest signed by the sender's
   device key. Every chunk is verified before it is written. A relay or
   server cannot substitute content or hashes.
3. Nothing reaches the destination folder unverified. Partial data lives in
   a hidden staging directory and is renamed into place only once complete.
4. Received paths are sanitised (no traversal, reserved names, or
   case-collisions) and files never overwrite existing ones.
5. Nothing is accepted without consent, except from peers the user marked
   verified and auto-accept.
