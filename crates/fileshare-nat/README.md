# FileShare NAT transports

`QuicTransport` implements `quic://ip:port` and `IceTransport` implements
`ice://rendezvous-host[:port]/peer-id`. Both yield a reliable ordered link
with one bidirectional QUIC stream per connection. QUIC negotiates
`fileshare/2` and uses an ephemeral self-signed certificate. The client
verifies the TLS handshake signature and accepts the certificate without
a configured trust root. Core authenticates the peer through Noise.

## Node integration

Inside a Tokio runtime, bind a `QuicTransport` once and clone it into
`IceTransport::new(quic.clone(), identity.peer_id(), authority, signaling,
config)`. Register both transports on the Node to expose both schemes.
Pass the rendezvous authority without a URL scheme or path. The signaling
adapter implements `fileshare_nat::Signaling` and routes the value passed to
`send` as the rendezvous `signal.data` field. `incoming` yields that field
paired with the authenticated `from` value from the rendezvous message.
The native ICE payload has an outer `protocol: "fileshare-ice/1"` field and
a `signal` object containing an offer or answer.

Bind `[::]:0` for dual-stack or `0.0.0.0:0` for IPv4. Wildcard binds gather
reachable interface addresses, including de-prioritized tunnels. IPv6
link-local addresses are skipped because scope identifiers are local to
each host. ICE signals loopback addresses on explicit loopback binds.
ICE refreshes candidates on each attempt. Direct QUIC advertises the host
addresses present when its listener starts.

Supply resolved UDP STUN and TURN endpoints in `IceConfig`. The built-in
STUN client discovers reflexive addresses against up to eight configured
servers. `StunClient::classify` distinguishes mapping and filtering when
the server provides an alternate origin. Use a fresh socket to measure
filtering before other traffic opens permissions. Without alternate-origin
support, the client can infer mapping behavior from multiple mapped
addresses; filtering stays unknown. The STUN module also exposes a
`binding_response` function and a basic UDP Binding service. [RFC 8489](https://www.rfc-editor.org/rfc/rfc8489.html), [RFC 5780](https://www.rfc-editor.org/rfc/rfc5780.html)

For automatic router leases, enable the `port-mapping` Cargo feature and
set `IceConfig::router_mapping`. The mapper tries PCP, NAT-PMP, then UPnP
IGD and renews the granted lease. Dropping the handle schedules deletion.
An explicit `RouterMapping` handle can also supply the current mapped
address to `QuicTransport::gather`. The mapper handles IPv4. Its gateway
discovery currently supports PCP and NAT-PMP on Linux and macOS, with
UPnP available separately. It targets the system's default gateway.
[port-control-client](https://docs.rs/port-control-client/0.2.2/port_control_client/)

## Connectivity checks

The node that sends the offer also opens the QUIC stream. Both peers send
bounded candidate checks on the shared socket. Checks use an attempt key
and the responder's salt, and a checked source address can become a
peer-reflexive candidate. The initiator races handshakes and nominates the
first completed connection. A ten-second QUIC keepalive keeps an active
mapping warm, and peer address changes can be handled by QUIC migration.

When three STUN observations show a small consistent port step, the peers
can try predicted ports. Optional IPv4 port spraying samples up to 64 high
ports on one advertised reflexive address, at two packets per 60 ms per
attempt with at most two concurrent sprays per transport. Enable it only
for a trusted signaling population. Sequential prediction and spraying
are best-effort. The native exchange is specific to FileShare; WebRTC
clients use their own ICE signaling.

TURN comes into play after the initial direct checks. When both sides
have allocations, checks can run relay-to-relay. A single allocation can
also pair with a reachable direct endpoint. TURN in this crate uses UDP,
so a firewall that blocks UDP to both the peer and the TURN service needs
a transport that can use TCP, such as the rendezvous WebSocket relay.

## TURN service

Call `turn::serve(Arc::new(NativeSocket::bind(control_addr)?), config)`.
The control socket also answers ordinary STUN Binding requests. Configure
the realm, long-term users or REST shared secret, and the bind and
advertised relay IPs. The operating system chooses one relay port for each
allocation, and the advertised IP must route those ports to the relay.
A service instance uses one relay IP family. REST usernames use
`expiration-unix-seconds:account`; use `turn::rest_password` on the
credential issuer.

The service implements Allocate, Refresh, CreatePermission, ChannelBind,
Send and Data indications, and UDP ChannelData. It uses long-term HMAC-SHA1
authentication with expiring, client-bound nonces, and enforces allocation,
permission, channel, payload, and bandwidth quotas. Private and local
relay destinations are disabled by default. The native client uses
indications, renews live allocations and permissions, and requests
deletion when dropped. This subset covers UDP with the legacy
long-term credential algorithm. TURN over TCP or TLS, dual allocations,
and password-algorithm negotiation are outside that subset. [RFC 5766](https://www.rfc-editor.org/rfc/rfc5766.html), [RFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html)

## Simulation and tests

Implement `datagram::DatagramSocket` and pass an `Arc` to
`QuicTransport::from_socket`. Return one datagram per receive with the
source address and optional destination IP, and honor the optional source
IP on send when the simulated network supports it. The adapter has a
single receive loop and bounds the queues for QUIC, probes, and TURN. A
simulator can change mappings, filtering, and delivery while QUIC and the
traversal protocols continue to use the same local socket.

The in-process NAT matrix exercises full-cone, restricted, and
port-restricted paths, both orientations of a port-restricted and
sequential symmetric pair, two sequential symmetric NATs, and full-cone
peers paired with non-sequential symmetric NATs. Those combinations
connect directly in the model. Two non-sequential symmetric NATs time
out on the direct path. Separate tests verify migration after a
deterministic port rebind and a Noise-authenticated file transfer via TURN
when the socket drops all direct traffic.

```sh
export CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/mnt/data/cargo-target/fs-nat
cargo test --offline -p fileshare-nat
cargo test --offline -p fileshare-nat --all-features
```

With a deployed STUN server, set `FILESHARE_STUN_SERVERS` to its resolved
`ip:port` values separated by commas and run
`cargo test --offline -p fileshare-nat public_stun -- --ignored --nocapture`.
On a network with port mapping enabled, run
`cargo test --offline -p fileshare-nat --features port-mapping live_router_mapping -- --ignored`
to create and release a temporary UDP mapping on the default gateway.
